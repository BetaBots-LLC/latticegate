//! The `#[wasm_bindgen]` surface: conversions only, no logic.
//!
//! Names are camelCase in JavaScript. Functions that fail throw an `Error`
//! with `name = "LatticegateError"`, a stable `code` and a `kind`; the
//! TypeScript wrapper turns it into its `LatticegateError` class.
//!
//! Calling these functions outside WebAssembly panics: they talk to the
//! JavaScript engine. Native tests use the modules underneath.
//!
//! # Secrets
//!
//! - Seeds, shared secrets and any text that may hold a private JWK enter
//!   as `Uint8Array` handles (never as JavaScript strings, which the
//!   wasm-bindgen glue would copy into heap blocks it frees without
//!   wiping, and may `realloc` for non-ASCII text). `secret_input`
//!   copies them into a buffer this crate owns and zeroizes.
//! - Every function that touches a secret runs it through `scrubbed`,
//!   which overwrites the dead stack below the export once the work is
//!   done: values moved by value between frames (a `SharedSecret`, a seed
//!   array) leave copies there that no `Zeroize` call reaches. This is a
//!   measured mitigation (the npm package's `test/memory-residue.test.ts`
//!   scans linear memory after every such call), not a guarantee: Rust
//!   does not specify stack layout.

use js_sys::{JsString, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use crate::{BindingError, info, policy, prims, tokens};

fn to_js(error: BindingError) -> JsValue {
    let js_error = js_sys::Error::new(&error.message);
    js_error.set_name("LatticegateError");
    // Setting a property on a fresh Error object cannot fail.
    let _ = Reflect::set(&js_error, &"code".into(), &error.code.into());
    let _ = Reflect::set(&js_error, &"kind".into(), &error.kind.into());
    js_error.into()
}

fn set(object: &Object, key: &str, value: &JsValue) {
    // Defining a property on a fresh plain object cannot fail.
    let _ = Reflect::set(object, &key.into(), value);
}

/// Copies a secret input into a buffer this crate owns and zeroizes, so
/// that no unwiped copy is left in the WebAssembly heap.
fn secret_input(bytes: &Uint8Array) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes.to_vec())
}

/// A fresh JavaScript array holding `bytes`; the caller's Rust copy is
/// zeroized when it is dropped.
fn secret_output(bytes: &[u8]) -> Uint8Array {
    Uint8Array::from(bytes)
}

/// The UTF-8 text in a buffer from [`secret_input`] (the TypeScript wrapper
/// encodes JWK text with `TextEncoder`, so it is always valid).
fn secret_text<'a>(bytes: &'a [u8], what: &str) -> Result<&'a str, JsValue> {
    core::str::from_utf8(bytes)
        .map_err(|_| to_js(BindingError::argument(format!("{what} is not UTF-8 text"))))
}

/// Stack overwritten after a call that touched a secret, in 8-byte words
/// (32 KiB). The primitive crates scrub the deep frames of their own
/// computations; what is left for the bindings is the by-value moves of
/// results through `latticegate`, `prims` and `tokens`, all within a few
/// KiB of this crate's exports (the npm package's memory-residue test found
/// them 0.5-2.5 KiB below the top of the stack). 32 KiB covers them with a
/// wide margin; its cost was within measurement noise of an ML-KEM-512
/// encapsulation (about 0.07 ms in Node.js 26, Apple M-series).
const SCRUB_WORDS: usize = 4096;

/// Writes zeros over `SCRUB_WORDS · 8` bytes of stack directly below the
/// caller's frame, with volatile stores the compiler may not remove. Never
/// inlined: its own frame is the area it clears.
#[inline(never)]
fn scrub_stack() {
    let mut area = [0_u64; SCRUB_WORDS];
    area.zeroize();
    core::hint::black_box(&area);
}

/// Runs `work` in frames below this one (the call goes through an opaque
/// `dyn` pointer so that it cannot be inlined into this frame), then
/// overwrites those now-dead frames with [`scrub_stack`]. `work` should
/// return JavaScript handles or heap-owning values, not secret bytes by
/// value, since this frame stays live until the export returns.
#[inline(never)]
fn scrubbed<T>(work: impl FnOnce() -> T) -> T {
    let mut work = Some(work);
    let mut result = None;
    {
        let mut call = || {
            if let Some(work) = work.take() {
                result = Some(work());
            }
        };
        let call: &mut dyn FnMut() = core::hint::black_box(&mut call);
        call();
    }
    scrub_stack();
    match result {
        Some(result) => result,
        // `call` ran exactly once above.
        None => unreachable!("scrubbed work did not run"),
    }
}

fn key_pair_object(pair: &prims::KeyPair) -> Object {
    let object = Object::new();
    set(&object, "algorithm", &pair.algorithm.into());
    set(
        &object,
        "publicKey",
        &Uint8Array::from(pair.public_key.as_slice()).into(),
    );
    set(&object, "privateKey", &secret_output(&pair.seed).into());
    object
}

/// JSON description of the backend and build (see [`info::backend_info`]).
#[wasm_bindgen(js_name = backendInfo)]
#[must_use]
pub fn backend_info() -> String {
    info::backend_info()
}

/// `{ algorithm, publicKey, privateKey }` for a new ML-DSA key; the
/// private key is the 32-byte seed.
///
/// # Errors
///
/// See [`prims::mldsa_generate`].
#[wasm_bindgen(js_name = mldsaGenerate)]
pub fn mldsa_generate(algorithm: &str) -> Result<Object, JsValue> {
    scrubbed(|| {
        let pair = prims::mldsa_generate(algorithm).map_err(to_js)?;
        Ok(key_pair_object(&pair))
    })
}

/// The public key of an ML-DSA seed.
///
/// # Errors
///
/// See [`prims::mldsa_public_key`].
#[wasm_bindgen(js_name = mldsaPublicKey)]
pub fn mldsa_public_key(algorithm: &str, seed: &Uint8Array) -> Result<Vec<u8>, JsValue> {
    scrubbed(|| prims::mldsa_public_key(algorithm, &secret_input(seed)).map_err(to_js))
}

/// Hedged ML-DSA signature with a context string.
///
/// # Errors
///
/// See [`prims::mldsa_sign`].
#[wasm_bindgen(js_name = mldsaSign)]
pub fn mldsa_sign(
    algorithm: &str,
    seed: &Uint8Array,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, JsValue> {
    scrubbed(|| prims::mldsa_sign(algorithm, &secret_input(seed), message, context).map_err(to_js))
}

/// ML-DSA verification: `false` for any signature that does not verify.
///
/// # Errors
///
/// See [`prims::mldsa_verify`].
#[wasm_bindgen(js_name = mldsaVerify)]
pub fn mldsa_verify(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<bool, JsValue> {
    prims::mldsa_verify(algorithm, public_key, message, signature, context).map_err(to_js)
}

/// `{ algorithm, publicKey, privateKey }` for a new ML-KEM key; the
/// private key is the 64-byte seed.
///
/// # Errors
///
/// See [`prims::mlkem_generate`].
#[wasm_bindgen(js_name = mlkemGenerate)]
pub fn mlkem_generate(algorithm: &str) -> Result<Object, JsValue> {
    scrubbed(|| {
        let pair = prims::mlkem_generate(algorithm).map_err(to_js)?;
        Ok(key_pair_object(&pair))
    })
}

/// The encapsulation key of an ML-KEM seed.
///
/// # Errors
///
/// See [`prims::mlkem_public_key`].
#[wasm_bindgen(js_name = mlkemPublicKey)]
pub fn mlkem_public_key(algorithm: &str, seed: &Uint8Array) -> Result<Vec<u8>, JsValue> {
    scrubbed(|| prims::mlkem_public_key(algorithm, &secret_input(seed)).map_err(to_js))
}

/// `{ ciphertext, sharedSecret }`.
///
/// # Errors
///
/// See [`prims::mlkem_encapsulate`].
#[wasm_bindgen(js_name = mlkemEncapsulate)]
pub fn mlkem_encapsulate(algorithm: &str, public_key: &[u8]) -> Result<Object, JsValue> {
    scrubbed(|| {
        let result = prims::mlkem_encapsulate(algorithm, public_key).map_err(to_js)?;
        let object = Object::new();
        set(
            &object,
            "ciphertext",
            &Uint8Array::from(result.ciphertext.as_slice()).into(),
        );
        set(
            &object,
            "sharedSecret",
            &secret_output(&result.shared_secret).into(),
        );
        Ok(object)
    })
}

/// The shared secret for a ciphertext.
///
/// # Errors
///
/// See [`prims::mlkem_decapsulate`].
#[wasm_bindgen(js_name = mlkemDecapsulate)]
pub fn mlkem_decapsulate(
    algorithm: &str,
    seed: &Uint8Array,
    ciphertext: &[u8],
) -> Result<Uint8Array, JsValue> {
    scrubbed(|| {
        let secret =
            prims::mlkem_decapsulate(algorithm, &secret_input(seed), ciphertext).map_err(to_js)?;
        Ok(secret_output(&secret))
    })
}

/// A new private `AKP` JWK, as JSON text.
///
/// # Errors
///
/// See [`tokens::jwk_generate`].
#[wasm_bindgen(js_name = jwkGenerate)]
pub fn jwk_generate(algorithm: &str) -> Result<JsString, JsValue> {
    scrubbed(|| {
        let jwk = tokens::jwk_generate(algorithm).map_err(to_js)?;
        Ok(JsString::from(jwk.as_str()))
    })
}

/// The private JWK of a raw key pair.
///
/// # Errors
///
/// See [`tokens::jwk_from_key_pair`].
#[wasm_bindgen(js_name = jwkFromKeyPair)]
pub fn jwk_from_key_pair(
    algorithm: &str,
    seed: &Uint8Array,
    public_key: Option<Vec<u8>>,
    kid: Option<String>,
) -> Result<JsString, JsValue> {
    scrubbed(|| {
        let jwk = tokens::jwk_from_key_pair(
            algorithm,
            &secret_input(seed),
            public_key.as_deref(),
            kid.as_deref(),
        )
        .map_err(to_js)?;
        Ok(JsString::from(jwk.as_str()))
    })
}

/// The public JWK of a raw public key.
///
/// # Errors
///
/// See [`tokens::jwk_from_public_key`].
#[wasm_bindgen(js_name = jwkFromPublicKey)]
pub fn jwk_from_public_key(
    algorithm: &str,
    public_key: &[u8],
    kid: Option<String>,
) -> Result<String, JsValue> {
    tokens::jwk_from_public_key(algorithm, public_key, kid.as_deref()).map_err(to_js)
}

/// The public JWK of a private JWK (UTF-8 JSON text).
///
/// # Errors
///
/// See [`tokens::jwk_to_public`].
#[wasm_bindgen(js_name = jwkToPublic)]
pub fn jwk_to_public(private_jwk: &Uint8Array) -> Result<String, JsValue> {
    scrubbed(|| {
        let text = secret_input(private_jwk);
        tokens::jwk_to_public(secret_text(&text, "the JWK")?).map_err(to_js)
    })
}

/// `{ algorithm, publicKey, privateKey, kid }` from a private JWK (UTF-8
/// JSON text).
///
/// # Errors
///
/// See [`tokens::jwk_to_key_pair`].
#[wasm_bindgen(js_name = jwkToKeyPair)]
pub fn jwk_to_key_pair(private_jwk: &Uint8Array) -> Result<Object, JsValue> {
    scrubbed(|| {
        let text = secret_input(private_jwk);
        let pair = tokens::jwk_to_key_pair(secret_text(&text, "the JWK")?).map_err(to_js)?;
        let object = Object::new();
        set(&object, "algorithm", &pair.algorithm.into());
        set(
            &object,
            "publicKey",
            &Uint8Array::from(pair.public_key.as_slice()).into(),
        );
        set(&object, "privateKey", &secret_output(&pair.seed).into());
        set(&object, "kid", &pair.kid.as_str().into());
        Ok(object)
    })
}

/// `{ algorithm, publicKey, kid }` from a public JWK (UTF-8 JSON text,
/// taken as bytes because a private JWK passed by mistake must be wiped
/// too).
///
/// # Errors
///
/// See [`tokens::jwk_to_public_key`].
#[wasm_bindgen(js_name = jwkToPublicKey)]
pub fn jwk_to_public_key(public_jwk: &Uint8Array) -> Result<Object, JsValue> {
    scrubbed(|| {
        let text = secret_input(public_jwk);
        let key = tokens::jwk_to_public_key(secret_text(&text, "the JWK")?).map_err(to_js)?;
        let object = Object::new();
        set(&object, "algorithm", &key.algorithm.into());
        set(
            &object,
            "publicKey",
            &Uint8Array::from(key.public_key.as_slice()).into(),
        );
        set(&object, "kid", &key.kid.as_str().into());
        Ok(object)
    })
}

/// The RFC 7638 / RFC 9964 thumbprint of a JWK (UTF-8 JSON text).
///
/// # Errors
///
/// See [`tokens::jwk_thumbprint`].
#[wasm_bindgen(js_name = jwkThumbprint)]
pub fn jwk_thumbprint(jwk: &Uint8Array) -> Result<String, JsValue> {
    scrubbed(|| {
        let text = secret_input(jwk);
        tokens::jwk_thumbprint(secret_text(&text, "the JWK")?).map_err(to_js)
    })
}

/// A JWK Set document from a JSON array of public JWKs (UTF-8 text, taken
/// as bytes so that a private JWK passed by mistake is wiped).
///
/// # Errors
///
/// See [`tokens::jwk_set`].
#[wasm_bindgen(js_name = jwkSet)]
pub fn jwk_set(public_jwks: &Uint8Array) -> Result<String, JsValue> {
    scrubbed(|| {
        let text = secret_input(public_jwks);
        tokens::jwk_set(secret_text(&text, "the JWK array")?).map_err(to_js)
    })
}

/// A signed JWT. The private JWK is UTF-8 JSON text.
///
/// # Errors
///
/// See [`tokens::jwt_sign`].
#[wasm_bindgen(js_name = jwtSign)]
pub fn jwt_sign(
    private_jwk: &Uint8Array,
    claims: &str,
    now: i64,
    expires_in: Option<i64>,
    typ: Option<String>,
) -> Result<String, JsValue> {
    scrubbed(|| {
        let text = secret_input(private_jwk);
        tokens::jwt_sign(
            secret_text(&text, "the JWK")?,
            claims,
            now,
            expires_in,
            typ.as_deref(),
        )
        .map_err(to_js)
    })
}

/// Verifies a JWT; JSON result. The keys are UTF-8 JSON text, taken as
/// bytes so that a private JWK passed by mistake is wiped.
///
/// # Errors
///
/// See [`tokens::jwt_verify`].
#[wasm_bindgen(js_name = jwtVerify)]
pub fn jwt_verify(token: &str, keys: &Uint8Array, options: &str) -> Result<String, JsValue> {
    scrubbed(|| {
        let text = secret_input(keys);
        tokens::jwt_verify(token, secret_text(&text, "the keys")?, options).map_err(to_js)
    })
}

/// `jwt_verify` with the ML-DSA verification left to the caller:
/// `{ algorithm, publicKey, message, signature, result | refusal, invalid }`
/// (see [`tokens::jwt_verify_prepare`]). `result` is the JSON `jwtVerify`
/// returns and `refusal` the error it throws if the signature verifies;
/// `invalid` is the error it throws if the signature does not. Without
/// `algorithm`, no check is left and `result` or `refusal` is the outcome.
///
/// # Errors
///
/// See [`tokens::jwt_verify_prepare`].
#[wasm_bindgen(js_name = jwtVerifyPrepare)]
pub fn jwt_verify_prepare(
    token: &str,
    keys: &Uint8Array,
    options: &str,
) -> Result<Object, JsValue> {
    scrubbed(|| {
        let text = secret_input(keys);
        let prepared = tokens::jwt_verify_prepare(token, secret_text(&text, "the keys")?, options)
            .map_err(to_js)?;
        let object = Object::new();
        set(
            &object,
            "signatureChecked",
            &prepared.signature_checked.into(),
        );
        if let Some(check) = &prepared.check {
            set(&object, "algorithm", &check.algorithm.into());
            set(
                &object,
                "publicKey",
                &Uint8Array::from(check.public_key.as_slice()).into(),
            );
            set(
                &object,
                "message",
                &Uint8Array::from(check.message.as_slice()).into(),
            );
            set(
                &object,
                "signature",
                &Uint8Array::from(check.signature.as_slice()).into(),
            );
        }
        match prepared.if_valid {
            Ok(result) => set(&object, "result", &result.into()),
            Err(error) => set(&object, "refusal", &to_js(error)),
        }
        set(&object, "invalid", &to_js(prepared.if_invalid));
        Ok(object)
    })
}

/// `jwt_sign` without the seed: `{ algorithm, publicKey, message | refusal,
/// seedError, mismatch }` (see
/// [`tokens::jwt_sign_prepare`]). The private JWK is UTF-8 JSON text whose
/// `priv` value the caller has replaced.
///
/// # Errors
///
/// See [`tokens::jwt_sign_prepare`].
#[wasm_bindgen(js_name = jwtSignPrepare)]
pub fn jwt_sign_prepare(
    private_jwk: &Uint8Array,
    claims: &str,
    now: i64,
    expires_in: Option<i64>,
    typ: Option<String>,
) -> Result<Object, JsValue> {
    scrubbed(|| {
        let text = secret_input(private_jwk);
        let prepared = tokens::jwt_sign_prepare(
            secret_text(&text, "the JWK")?,
            claims,
            now,
            expires_in,
            typ.as_deref(),
        )
        .map_err(to_js)?;
        let object = Object::new();
        set(&object, "algorithm", &prepared.algorithm.into());
        set(
            &object,
            "publicKey",
            &Uint8Array::from(prepared.public_key.as_slice()).into(),
        );
        match prepared.signing_input {
            Ok(input) => set(
                &object,
                "message",
                &Uint8Array::from(input.as_bytes()).into(),
            ),
            Err(error) => set(&object, "refusal", &to_js(error)),
        }
        set(&object, "seedError", &to_js(prepared.seed_error));
        set(&object, "mismatch", &to_js(prepared.mismatch_error));
        Ok(object)
    })
}

/// A private JWK checked without its seed: `{ algorithm, publicKey, kid,
/// publicJwk, thumbprint, seedError, mismatch }` (see
/// [`tokens::jwk_private_prepare`]). The JWK is UTF-8 JSON text whose `priv`
/// value the caller has replaced.
///
/// # Errors
///
/// See [`tokens::jwk_private_prepare`].
#[wasm_bindgen(js_name = jwkPrivatePrepare)]
pub fn jwk_private_prepare(private_jwk: &Uint8Array) -> Result<Object, JsValue> {
    scrubbed(|| {
        let text = secret_input(private_jwk);
        let info = tokens::jwk_private_prepare(secret_text(&text, "the JWK")?).map_err(to_js)?;
        let object = Object::new();
        set(&object, "algorithm", &info.algorithm.into());
        set(
            &object,
            "publicKey",
            &Uint8Array::from(info.public_key.as_slice()).into(),
        );
        set(&object, "kid", &info.kid.as_str().into());
        set(&object, "publicJwk", &info.public_jwk.as_str().into());
        set(&object, "thumbprint", &info.thumbprint.as_str().into());
        set(&object, "seedError", &to_js(info.seed_error));
        set(&object, "mismatch", &to_js(info.mismatch_error));
        Ok(object)
    })
}

/// `jwk.fromKeyPair`'s error where the public key given is not the seed's.
#[wasm_bindgen(js_name = keyPairMismatch)]
#[must_use]
pub fn key_pair_mismatch() -> JsValue {
    to_js(tokens::key_pair_mismatch_error())
}

/// The checks of `mlkemEncapsulate` before it encapsulates: the algorithm,
/// the key's length and FIPS 203, Section 7.2.
///
/// # Errors
///
/// See [`prims::mlkem_check_public_key`].
#[wasm_bindgen(js_name = mlkemCheckPublicKey)]
pub fn mlkem_check_public_key(algorithm: &str, public_key: &[u8]) -> Result<(), JsValue> {
    prims::mlkem_check_public_key(algorithm, public_key).map_err(to_js)
}

/// The compact JWS for a signing input and its signature.
///
/// # Errors
///
/// See [`tokens::jws_finish`].
#[wasm_bindgen(js_name = jwsFinish)]
pub fn jws_finish(
    algorithm: &str,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<String, JsValue> {
    let input = core::str::from_utf8(signing_input).map_err(|_| {
        to_js(BindingError::argument(
            "the signing input is not UTF-8 text",
        ))
    })?;
    tokens::jws_finish(algorithm, input, signature).map_err(to_js)
}

/// A policy decision; JSON result.
///
/// # Errors
///
/// See [`policy::policy_check`].
#[wasm_bindgen(js_name = policyCheck)]
pub fn policy_check(
    profile: &str,
    algorithm: &str,
    use_: &str,
    date: &str,
) -> Result<String, JsValue> {
    policy::policy_check(profile, algorithm, use_, date).map_err(to_js)
}

/// A token size budget; JSON result.
///
/// # Errors
///
/// See [`policy::policy_token_budget`].
#[wasm_bindgen(js_name = policyTokenBudget)]
pub fn policy_token_budget(profile: &str, token: &str, date: &str) -> Result<String, JsValue> {
    policy::policy_token_budget(profile, token, date).map_err(to_js)
}

/// A profile summary; JSON result.
///
/// # Errors
///
/// See [`policy::policy_profile`].
#[wasm_bindgen(js_name = policyProfile)]
pub fn policy_profile(profile: &str) -> Result<String, JsValue> {
    policy::policy_profile(profile).map_err(to_js)
}

/// The names of the built-in profiles.
#[wasm_bindgen(js_name = policyProfileNames)]
#[must_use]
pub fn policy_profile_names() -> Vec<String> {
    policy::policy_profile_names()
        .into_iter()
        .map(str::to_owned)
        .collect()
}
