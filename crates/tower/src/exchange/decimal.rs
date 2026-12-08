//! JSON numbers as exact decimals, computed with integers only: whether a
//! number is an integer or zero, its magnitude, its floor and ceiling as
//! `i64`, and JavaScript's text for a safe integer. The provider token's
//! numbers are untrusted input, and this crate does no floating-point
//! arithmetic; where JavaScript's doubles would round a value, the callers
//! refuse it instead (see `docs/parity.md`).

/// The magnitude from which a number counts as out of range: 10^308. Doubles
/// end near 1.8e308, so `JSON.parse` turns most larger values into
/// `Infinity`; here every value of 10^308 or more is treated as not finite,
/// which is the stricter of the two.
const OUT_OF_RANGE_MAGNITUDE: i64 = 308;

/// Exponents are clamped to this: every check saturates long before.
const EXPONENT_LIMIT: i64 = 1_000_000_000;

/// The largest integer JavaScript represents exactly: 2^53 - 1.
pub(crate) const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// A JSON number: a sign, its significant digits and the power of ten of
/// the last of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Decimal {
    negative: bool,
    /// ASCII digits without leading or trailing zeros; empty for zero.
    digits: Vec<u8>,
    exponent: i64,
}

fn length(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

impl Decimal {
    /// Reads a number in JSON's grammar (RFC 8259, Section 6), or `None`.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let mut at = 0;
        let negative = bytes.first() == Some(&b'-');
        if negative {
            at += 1;
        }
        let run = |at: &mut usize| {
            let from = *at;
            while bytes.get(*at).is_some_and(u8::is_ascii_digit) {
                *at += 1;
            }
            from
        };
        let start = run(&mut at);
        let integer = &bytes[start..at];
        if integer.is_empty() || (integer.len() > 1 && integer[0] == b'0') {
            return None;
        }
        let mut fraction: &[u8] = &[];
        if bytes.get(at) == Some(&b'.') {
            at += 1;
            let start = run(&mut at);
            fraction = &bytes[start..at];
            if fraction.is_empty() {
                return None;
            }
        }
        let mut exponent: i64 = 0;
        if matches!(bytes.get(at), Some(b'e' | b'E')) {
            at += 1;
            let minus = bytes.get(at) == Some(&b'-');
            if matches!(bytes.get(at), Some(b'+' | b'-')) {
                at += 1;
            }
            let start = run(&mut at);
            if start == at {
                return None;
            }
            for &digit in &bytes[start..at] {
                exponent = (exponent * 10 + i64::from(digit - b'0')).min(EXPONENT_LIMIT);
            }
            if minus {
                exponent = -exponent;
            }
        }
        if at != bytes.len() {
            return None;
        }
        let mut digits: Vec<u8> = integer.iter().chain(fraction).copied().collect();
        exponent -= length(fraction.len());
        let leading = digits.iter().take_while(|&&digit| digit == b'0').count();
        digits.drain(..leading);
        while digits.last() == Some(&b'0') {
            digits.pop();
            exponent += 1;
        }
        if digits.is_empty() {
            exponent = 0;
        }
        Some(Self {
            negative: negative && !digits.is_empty(),
            digits,
            exponent,
        })
    }

    /// Whether the value is zero (`-0` included).
    pub(crate) fn is_zero(&self) -> bool {
        self.digits.is_empty()
    }

    /// Whether the value is a whole number.
    pub(crate) fn is_integer(&self) -> bool {
        self.exponent >= 0
    }

    /// The number of digits after the decimal point (0 for an integer).
    pub(crate) fn fraction_digits(&self) -> i64 {
        (-self.exponent).max(0)
    }

    /// The power of ten of the leading digit, or `None` for zero.
    fn magnitude(&self) -> Option<i64> {
        (!self.is_zero()).then(|| length(self.digits.len()) - 1 + self.exponent)
    }

    /// Whether the magnitude is 10^308 or more: treated as not finite.
    pub(crate) fn out_of_range(&self) -> bool {
        self.magnitude()
            .is_some_and(|magnitude| magnitude >= OUT_OF_RANGE_MAGNITUDE)
    }

    /// The absolute value of the integer part, or `None` beyond `u128`.
    fn integer_part(&self) -> Option<u128> {
        let whole = length(self.digits.len()) + self.exponent.min(0);
        if whole <= 0 {
            return Some(0);
        }
        if whole + self.exponent.max(0) > 38 {
            return None;
        }
        let mut value: u128 = 0;
        for &digit in self.digits.iter().take(usize::try_from(whole).ok()?) {
            value = value * 10 + u128::from(digit - b'0');
        }
        for _ in 0..self.exponent.max(0) {
            value *= 10;
        }
        Some(value)
    }

    /// The absolute value of the integer part is below `bound`.
    pub(crate) fn integer_part_below(&self, bound: u128) -> bool {
        self.integer_part().is_some_and(|value| value < bound)
    }

    /// The floor and the ceiling, saturated to the range of `i64`.
    pub(crate) fn floor_ceil(&self) -> (i64, i64) {
        let fraction = !self.is_integer();
        let Some(whole) = self.integer_part() else {
            return if self.negative {
                (i64::MIN, i64::MIN)
            } else {
                (i64::MAX, i64::MAX)
            };
        };
        let up = whole.saturating_add(u128::from(fraction));
        let positive = |value: u128| i64::try_from(value).unwrap_or(i64::MAX);
        let negative = |value: u128| i64::try_from(value).map(|value| -value).unwrap_or(i64::MIN);
        if self.negative {
            (negative(up), negative(whole))
        } else {
            (positive(whole), positive(up))
        }
    }

    /// The value, if it is an integer of magnitude at most 2^53 - 1.
    pub(crate) fn safe_integer(&self) -> Option<i64> {
        if !self.is_integer() {
            return None;
        }
        let (value, _) = self.floor_ceil();
        (value.unsigned_abs() <= MAX_SAFE_INTEGER.unsigned_abs()).then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{Decimal, MAX_SAFE_INTEGER};

    fn decimal(text: &str) -> Decimal {
        Decimal::parse(text).unwrap_or_else(|| panic!("{text}"))
    }

    #[test]
    fn json_grammar() {
        for bad in [
            "", "-", "01", "1.", ".5", "+1", "1e", "1e+", "0x1", "1 ", "--1", "1.2.3",
        ] {
            assert!(Decimal::parse(bad).is_none(), "{bad:?}");
        }
        assert_eq!(decimal("-0"), decimal("0"));
        assert_eq!(decimal("1.50e1"), decimal("15"));
        assert_eq!(decimal("1767225600.0"), decimal("1.7672256e9"));
    }

    #[test]
    fn floor_and_ceiling_without_floating_point() {
        for (text, floor, ceil) in [
            ("1767225600", 1_767_225_600, 1_767_225_600),
            ("1767225600.5", 1_767_225_600, 1_767_225_601),
            ("1767225600.9", 1_767_225_600, 1_767_225_601),
            ("-1.5", -2, -1),
            ("-0", 0, 0),
            ("0.000001", 0, 1),
            ("1e-400", 0, 1),
            ("2.5e3", 2500, 2500),
            ("1e30", i64::MAX, i64::MAX),
            ("-1e30", i64::MIN, i64::MIN),
            ("9223372036854775808", i64::MAX, i64::MAX),
        ] {
            assert_eq!(decimal(text).floor_ceil(), (floor, ceil), "{text}");
        }
    }

    #[test]
    fn classification() {
        assert!(decimal("1e308").out_of_range());
        assert!(decimal("-1.5e400").out_of_range());
        assert!(!decimal("9.99e307").out_of_range());
        assert!(!decimal("1e-400").out_of_range());
        assert_eq!(decimal("1767225600.25").fraction_digits(), 2);
        assert!(decimal("0").is_zero() && decimal("-0.0").is_zero());
        assert_eq!(
            decimal("9007199254740991").safe_integer(),
            Some(MAX_SAFE_INTEGER)
        );
        assert_eq!(
            decimal("-9007199254740991").safe_integer(),
            Some(-MAX_SAFE_INTEGER)
        );
        assert_eq!(decimal("9007199254740992").safe_integer(), None);
        assert_eq!(decimal("1.5").safe_integer(), None);
        assert!(decimal("4294967295.5").integer_part_below(1 << 32));
        assert!(!decimal("4294967296.5").integer_part_below(1 << 32));
    }
}
