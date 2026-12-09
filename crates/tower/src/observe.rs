//! What the layer and the key-set cache call to record a verification or a
//! fetch: the probes of the `telemetry` module with that feature, and
//! probes that do nothing (and compile to nothing) without it.

#[cfg(feature = "telemetry")]
pub(crate) use crate::telemetry::{FetchProbe, VerificationProbe, describe};

#[cfg(not(feature = "telemetry"))]
mod off {
    use http::HeaderMap;
    use latticegate_jose::Algorithm;

    use crate::remote::FetchReason;
    use crate::{KeySetError, Rejection};

    /// Records nothing.
    pub(crate) struct VerificationProbe;

    impl VerificationProbe {
        #[inline(always)]
        pub(crate) fn start() -> Self {
            Self
        }

        #[inline(always)]
        pub(crate) fn accepted(self, _algorithm: Algorithm) {}

        #[inline(always)]
        pub(crate) fn refused(self, _rejection: &Rejection, _headers: &HeaderMap) {}
    }

    /// Records nothing.
    pub(crate) struct FetchProbe;

    impl FetchProbe {
        #[inline(always)]
        pub(crate) fn start(_reason: FetchReason) -> Self {
            Self
        }

        #[inline(always)]
        pub(crate) fn finish<T>(self, _outcome: &Result<T, KeySetError>) {}
    }

    /// Describes nothing.
    #[inline(always)]
    pub(crate) fn describe() {}
}

#[cfg(not(feature = "telemetry"))]
pub(crate) use off::{FetchProbe, VerificationProbe, describe};
