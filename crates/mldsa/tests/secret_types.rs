//! Compile-time guards that the secret key types keep the trait surface the
//! crate documents (added from the independent side-channel review).
//!
//! `SigningKey` must implement neither `Clone`, `Copy`, `PartialEq` nor
//! `Hash` (an accidental derive would add untracked copies or a
//! variable-time comparison of key material), and it must have drop glue
//! (its `Drop` zeroizes the key). These are coverage additions, not bug
//! demonstrations: every assertion here holds today, and the file stops
//! compiling if a future change adds one of the traits.

#![allow(missing_docs)]

/// The "ambiguous impl" trick: `<T as NotImpl<_>>::check` resolves only when
/// exactly one impl applies, that is, when `T` does not implement the trait
/// guarded by the second impl.
macro_rules! assert_not_impl {
    ($ty:ty, $bound:path, $marker:ident) => {
        const _: () = {
            trait NotImpl<A> {
                fn check() {}
            }
            impl<T: ?Sized> NotImpl<()> for T {}
            #[allow(dead_code)]
            struct $marker;
            impl<T: ?Sized + $bound> NotImpl<$marker> for T {}
            #[allow(dead_code)]
            fn guard() {
                <$ty as NotImpl<_>>::check();
            }
        };
    };
}

macro_rules! secret_type_guards {
    ($tests:ident, $module:ident) => {
        mod $tests {
            use latticegate_mldsa::$module::SigningKey;

            assert_not_impl!(SigningKey, Clone, IsClone);
            assert_not_impl!(SigningKey, Copy, IsCopy);
            assert_not_impl!(SigningKey, PartialEq, IsPartialEq);
            assert_not_impl!(SigningKey, core::hash::Hash, IsHash);

            #[test]
            fn signing_key_has_zeroizing_drop_glue() {
                assert!(core::mem::needs_drop::<SigningKey>());
            }

            /// Debug output reveals neither the seed nor any byte string of
            /// the expanded key (beyond the public ρ it shares with pk).
            #[test]
            fn debug_output_has_no_secret_bytes() {
                let seed = [0xc3u8; 32];
                let sk = SigningKey::from_seed(&seed);
                let text = format!("{sk:?} {sk:#?}");
                let expanded = sk.to_expanded_bytes();
                let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                // K (bytes 32..64) and the first bytes of s1 must not appear.
                assert!(!text.contains(&hex(&expanded[32..40])));
                assert!(!text.contains(&hex(&expanded[128..136])));
                assert!(!text.contains(&hex(&seed[..8])));
            }
        }
    };
}

secret_type_guards!(mldsa44_guards, mldsa44);
secret_type_guards!(mldsa65_guards, mldsa65);
secret_type_guards!(mldsa87_guards, mldsa87);
