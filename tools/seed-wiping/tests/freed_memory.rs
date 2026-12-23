//! A global allocator that searches every block for a marker as it is freed.
//!
//! What this shows is limited to the heap: copies on the stack or in
//! registers are not seen, and neither is what `serde_json` keeps in its
//! scratch buffer when a string is written with escapes, which is a known
//! exception (the last case records it).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use latticegate_jose::{Algorithm, JwkSet, SigningKey, VerifyingKey, classical};

/// The seed is these 32 bytes, so that both of its forms are known here.
const SEED: [u8; 32] = *b"seed-wiping marker, 32 bytes ...";
/// `SEED` in base64url.
const SEED_TEXT: &str = "c2VlZC13aXBpbmcgbWFya2VyLCAzMiBieXRlcyAuLi4";

thread_local! {
    /// Blocks freed with the seed in them while counting; `None`: not counting.
    static FOUND: Cell<Option<usize>> = const { Cell::new(None) };
}

struct Searching;

fn search(block: &[u8]) {
    let _ = FOUND.try_with(|found| {
        if let Some(count) = found.get() {
            let holds = |marker: &[u8]| block.windows(marker.len()).any(|part| part == marker);
            // Half of either form is enough: a block may be cut or reused.
            if holds(&SEED_TEXT.as_bytes()[..20]) || holds(&SEED[..16]) {
                found.set(Some(count + 1));
            }
        }
    });
}

// SAFETY: every method passes its arguments on to `System` unchanged, or, for
// `realloc`, does what the trait's default does with the same layouts.
unsafe impl GlobalAlloc for Searching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that `search` never reads uninitialised memory.
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the block is live, `layout.size()` bytes long, and was
        // zeroed when allocated.
        search(unsafe { std::slice::from_raw_parts(pointer, layout.size()) });
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // Always moves, so that a grown block's old copy is searched too.
        // SAFETY: the caller guarantees a valid size for this alignment.
        let grown = unsafe { Layout::from_size_align_unchecked(size, layout.align()) };
        // SAFETY: as `alloc`.
        let new = unsafe { self.alloc(grown) };
        if !new.is_null() {
            // SAFETY: both blocks are live, do not overlap, and are at least
            // this long.
            unsafe { std::ptr::copy_nonoverlapping(pointer, new, layout.size().min(size)) };
            // SAFETY: the caller's contract is `dealloc`'s.
            unsafe { self.dealloc(pointer, layout) };
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Searching = Searching;

/// How many blocks `call` frees with the seed in them, and its result.
fn freed_with_seed<T>(call: impl FnOnce() -> T) -> (usize, T) {
    FOUND.set(Some(0));
    let result = call();
    (FOUND.take().expect("counting"), result)
}

#[test]
fn no_block_is_freed_with_the_seed_in_it() {
    let key = SigningKey::from_seed(Algorithm::MlDsa65, &SEED).unwrap();
    let jwk = key.to_jwk().to_string();
    assert!(jwk.contains(SEED_TEXT));
    let body = jwk.strip_suffix('}').unwrap();

    // The search works: an unwiped copy is found.
    let (found, ()) = freed_with_seed(|| drop(std::hint::black_box(SEED_TEXT.to_owned())));
    assert_eq!(found, 1, "the control");

    let sign = |jwk: &str| SigningKey::from_jwk(jwk).is_ok();
    let public = |jwk: &str| VerifyingKey::from_jwk(jwk).is_ok();
    let set = |json: &str| JwkSet::from_json(json).is_ok();
    let old = |jwk: &str| classical::from_jwk(jwk).is_ok();
    let seed = format!(r#""priv":"{SEED_TEXT}""#);
    let ec = r#""kty":"EC","crv":"P-256","alg":"ES256""#;
    type Import<'a> = &'a dyn Fn(&str) -> bool;
    let cases: Vec<(&str, Import<'_>, String, bool)> = vec![
        ("a good key", &sign, jwk.clone(), true),
        (
            "duplicate kid",
            &sign,
            format!(r#"{body},"kid":"a","kid":"b"}}"#),
            false,
        ),
        ("duplicate priv", &sign, format!("{{{seed},{seed}}}"), false),
        ("truncated", &sign, format!(r#"{{{seed},"x":"#), false),
        ("cut after priv", &sign, format!("{{{seed}"), false),
        ("text after it", &sign, format!("{jwk} x"), false),
        (
            "nested, truncated",
            &sign,
            format!(r#"{{"a":[{{{seed}}},"#),
            false,
        ),
        ("in an array", &sign, format!("[{jwk}]"), false),
        (
            "too deep",
            &sign,
            format!(r#"{{{seed},"x":{}"#, "[".repeat(200)),
            false,
        ),
        (
            "priv not a string",
            &sign,
            format!(r#"{{"priv":["{SEED_TEXT}"]}}"#),
            false,
        ),
        (
            "unknown alg",
            &sign,
            jwk.replace("ML-DSA-65", "ML-DSA-99"),
            false,
        ),
        (
            "wrong pub",
            &sign,
            jwk.replace(r#""pub":""#, r#""pub":"AAAA"#),
            false,
        ),
        ("as a public key", &public, jwk.clone(), false),
        (
            "d in a public key",
            &public,
            format!(r#"{body},"d":"{SEED_TEXT}"}}"#),
            false,
        ),
        (
            "d, no priv",
            &public,
            format!(r#"{{"kty":"AKP","alg":"ML-DSA-65","d":"{SEED_TEXT}"}}"#),
            false,
        ),
        ("in a set", &set, format!(r#"{{"keys":[{jwk}]}}"#), true),
        ("as a set", &set, jwk.clone(), false),
        (
            "next to keys",
            &set,
            format!(r#"{{"keys":[],{seed}}}"#),
            true,
        ),
        (
            "a set with text",
            &set,
            format!(r#"{{"keys":["{SEED_TEXT}"]}}"#),
            true,
        ),
        (
            "d in a set",
            &set,
            format!(r#"{{"keys":[{{{ec},"d":"{SEED_TEXT}"}}]}}"#),
            true,
        ),
        (
            "a classical private key",
            &old,
            format!(r#"{{{ec},"d":"{SEED_TEXT}"}}"#),
            false,
        ),
    ];
    for (name, import, text, accepted) in cases {
        let (found, result) = freed_with_seed(|| import(&text));
        assert_eq!(result, accepted, "{name}");
        assert_eq!(found, 0, "{name}: blocks freed with the seed in them");
    }

    let (found, text) = freed_with_seed(|| key.to_jwk());
    assert_eq!(found, 0, "to_jwk");
    let (found, ()) = freed_with_seed(|| drop((key, text)));
    assert_eq!(found, 0, "dropping the key and its JWK");
}

/// The exception the README names: `serde_json` decodes a string written with
/// escapes in a buffer of its own. If this fails because nothing is found,
/// the exception is gone and the README can drop it.
#[test]
fn an_escaped_seed_stays_in_the_scratch_buffer_of_serde_json() {
    let key = SigningKey::from_seed(Algorithm::MlDsa65, &SEED).unwrap();
    let jwk = key
        .to_jwk()
        .replace(SEED_TEXT, &format!("\\u0063{}", &SEED_TEXT[1..]));
    let (found, imported) = freed_with_seed(|| SigningKey::from_jwk(&jwk).is_ok());
    assert!(imported);
    assert_eq!(found, 1);
}
