//! Compile-time guards that the secret key types keep the trait surface the
//! crate documents.
//!
//! `SigningKey` must implement neither `Clone`, `Copy`, `PartialEq` nor
//! `Hash` (an accidental derive would add untracked copies or a
//! variable-time comparison of key material), and it must have drop glue
//! (its `Drop` zeroizes the key). The file stops compiling if a future
//! change adds one of the traits.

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
            use latticegate_slhdsa::$module::{SEED_LEN, SigningKey};

            assert_not_impl!(SigningKey, Clone, IsClone);
            assert_not_impl!(SigningKey, Copy, IsCopy);
            assert_not_impl!(SigningKey, PartialEq, IsPartialEq);
            assert_not_impl!(SigningKey, core::hash::Hash, IsHash);

            #[test]
            fn signing_key_has_zeroizing_drop_glue() {
                assert!(core::mem::needs_drop::<SigningKey>());
            }

            /// Debug output reveals neither SK.seed nor SK.prf.
            #[test]
            fn debug_output_has_no_secret_bytes() {
                let mut seed = [0u8; SEED_LEN];
                for (i, byte) in seed.iter_mut().enumerate() {
                    *byte = u8::try_from(i).unwrap().wrapping_mul(29).wrapping_add(0x41);
                }
                let sk = SigningKey::from_seed(&seed);
                let text = format!("{sk:?} {sk:#?}");
                let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                let n = SEED_LEN / 3;
                assert!(!text.contains(&hex(&seed[..8])));
                assert!(!text.contains(&hex(&seed[n..n + 8])));
                assert_eq!(
                    text,
                    concat!(
                        stringify!($module),
                        "::SigningKey { .. } ",
                        stringify!($module),
                        "::SigningKey { .. }"
                    )
                );
            }
        }
    };
}

secret_type_guards!(shake128s_guards, shake128s);
secret_type_guards!(shake128f_guards, shake128f);
secret_type_guards!(shake192s_guards, shake192s);
secret_type_guards!(shake192f_guards, shake192f);
secret_type_guards!(shake256s_guards, shake256s);
secret_type_guards!(shake256f_guards, shake256f);
