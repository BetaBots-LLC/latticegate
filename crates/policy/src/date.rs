//! A minimal civil (calendar) date in the proleptic Gregorian calendar.
//!
//! Policy dates are whole days ("deprecated after 2030-12-31"), so this crate
//! needs no time zones, no times of day and no date-time dependency. The only
//! function that looks at the system clock is [`CivilDate::today_utc`], and
//! nothing in this crate calls it on your behalf: every decision takes an
//! explicit "as of" date.

use core::fmt;
use core::str::FromStr;

/// A calendar date (year, month, day) between 0001-01-01 and 9999-12-31.
///
/// Dates order chronologically. The text form is `YYYY-MM-DD` (ISO 8601
/// calendar date, extended format), which is also how dates are written in
/// profile files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDate {
    // Field order matters: the derived `Ord` compares year, then month, then day.
    year: u16,
    month: u8,
    day: u8,
}

/// Why a date could not be built or parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DateError {
    /// The text is not of the form `YYYY-MM-DD` with ASCII digits.
    Format(String),
    /// The year, month or day is out of range (for example 2026-02-29).
    OutOfRange {
        /// Year as given.
        year: u32,
        /// Month as given.
        month: u32,
        /// Day as given.
        day: u32,
    },
}

impl fmt::Display for DateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(text) => write!(
                f,
                "invalid date {text:?}: expected YYYY-MM-DD, for example 2030-12-31"
            ),
            Self::OutOfRange { year, month, day } => write!(
                f,
                "invalid date {year:04}-{month:02}-{day:02}: no such day in the calendar \
                 (years 0001 to 9999 are supported)"
            ),
        }
    }
}

impl std::error::Error for DateError {}

const fn is_leap(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Number of days from 1970-01-01 to the given date (negative before 1970).
///
/// Howard Hinnant's `days_from_civil`, restated with explicit integer types.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

impl CivilDate {
    /// The earliest supported date, 0001-01-01.
    pub const MIN: Self = Self {
        year: 1,
        month: 1,
        day: 1,
    };

    /// The latest supported date, 9999-12-31.
    pub const MAX: Self = Self {
        year: 9999,
        month: 12,
        day: 31,
    };

    /// Builds a date, checking that it exists in the calendar.
    ///
    /// # Errors
    ///
    /// [`DateError::OutOfRange`] if the year is outside 1..=9999 or the day
    /// does not exist in that month.
    pub fn new(year: u32, month: u32, day: u32) -> Result<Self, DateError> {
        let out_of_range = DateError::OutOfRange { year, month, day };
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return Err(out_of_range);
        }
        if day == 0 || day > days_in_month(year, month) {
            return Err(out_of_range);
        }
        Ok(Self {
            year: u16::try_from(year).map_err(|_| out_of_range.clone())?,
            month: u8::try_from(month).map_err(|_| out_of_range.clone())?,
            day: u8::try_from(day).map_err(|_| out_of_range)?,
        })
    }

    /// Parses a date written as `YYYY-MM-DD` (exactly four, two and two ASCII
    /// digits). No other form is accepted.
    ///
    /// # Errors
    ///
    /// [`DateError::Format`] for anything that is not `YYYY-MM-DD`, and
    /// [`DateError::OutOfRange`] for a well-formed date that does not exist.
    pub fn parse(text: &str) -> Result<Self, DateError> {
        let bytes = text.as_bytes();
        let format_error = || DateError::Format(text.to_owned());
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return Err(format_error());
        }
        let number = |range: core::ops::Range<usize>| -> Result<u32, DateError> {
            let mut value = 0u32;
            for &b in &bytes[range] {
                if !b.is_ascii_digit() {
                    return Err(format_error());
                }
                value = value * 10 + u32::from(b - b'0');
            }
            Ok(value)
        };
        Self::new(number(0..4)?, number(5..7)?, number(8..10)?)
    }

    /// The year (1..=9999).
    #[must_use]
    pub const fn year(self) -> u32 {
        self.year as u32
    }

    /// The month (1..=12).
    #[must_use]
    pub const fn month(self) -> u32 {
        self.month as u32
    }

    /// The day of the month (1..=31).
    #[must_use]
    pub const fn day(self) -> u32 {
        self.day as u32
    }

    /// Days since 1970-01-01 (negative for earlier dates).
    #[must_use]
    pub fn days_since_unix_epoch(self) -> i64 {
        days_from_civil(
            i64::from(self.year),
            i64::from(self.month),
            i64::from(self.day),
        )
    }

    /// The date that is `days` days after 1970-01-01, or `None` if it falls
    /// outside 0001-01-01..=9999-12-31.
    #[must_use]
    pub fn from_days_since_unix_epoch(days: i64) -> Option<Self> {
        if days < Self::MIN.days_since_unix_epoch() || days > Self::MAX.days_since_unix_epoch() {
            return None;
        }
        let (year, month, day) = civil_from_days(days);
        Self::new(
            u32::try_from(year).ok()?,
            u32::try_from(month).ok()?,
            u32::try_from(day).ok()?,
        )
        .ok()
    }

    /// The following day, or `None` after 9999-12-31.
    #[must_use]
    pub fn next_day(self) -> Option<Self> {
        Self::from_days_since_unix_epoch(self.days_since_unix_epoch() + 1)
    }

    /// The preceding day, or `None` before 0001-01-01.
    #[must_use]
    pub fn previous_day(self) -> Option<Self> {
        Self::from_days_since_unix_epoch(self.days_since_unix_epoch() - 1)
    }

    /// Today's date in UTC according to the system clock.
    ///
    /// This is the only place in the crate that reads the clock, and only
    /// when you call it. A clock set before 1970 is treated as 1970-01-01.
    #[must_use]
    pub fn today_utc() -> Self {
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX);
        Self::from_days_since_unix_epoch(days).unwrap_or(Self::MAX)
    }
}

impl fmt::Display for CivilDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl FromStr for CivilDate {
    type Err = DateError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl<'de> serde::Deserialize<'de> for CivilDate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = CivilDate;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a date written as a quoted string, for example \"2030-12-31\"")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<CivilDate, E> {
                CivilDate::parse(text).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats() {
        let date = CivilDate::parse("2030-12-31").unwrap();
        assert_eq!((date.year(), date.month(), date.day()), (2030, 12, 31));
        assert_eq!(date.to_string(), "2030-12-31");
    }

    #[test]
    fn rejects_bad_text() {
        for text in [
            "",
            "2030-1-31",
            "2030/12/31",
            "20301231",
            "2030-12-31Z",
            "+030-12-31",
            "2030-12-3a",
        ] {
            assert!(
                matches!(CivilDate::parse(text), Err(DateError::Format(_))),
                "{text}"
            );
        }
    }

    #[test]
    fn rejects_impossible_days() {
        for text in [
            "2026-02-29",
            "2030-13-01",
            "2030-00-10",
            "2030-04-31",
            "0000-01-01",
        ] {
            assert!(
                matches!(CivilDate::parse(text), Err(DateError::OutOfRange { .. })),
                "{text}"
            );
        }
        assert!(CivilDate::parse("2028-02-29").is_ok());
        assert!(CivilDate::parse("2000-02-29").is_ok());
        assert!(CivilDate::parse("1900-02-29").is_err());
    }

    #[test]
    fn orders_chronologically() {
        let a = CivilDate::parse("2030-12-31").unwrap();
        let b = CivilDate::parse("2031-01-01").unwrap();
        assert!(a < b);
        assert_eq!(a.next_day(), Some(b));
        assert_eq!(b.previous_day(), Some(a));
    }

    #[test]
    fn epoch_round_trip() {
        let epoch = CivilDate::parse("1970-01-01").unwrap();
        assert_eq!(epoch.days_since_unix_epoch(), 0);
        for days in [-719_162, -1, 0, 1, 20_000, 22_000, 2_932_896] {
            let date = CivilDate::from_days_since_unix_epoch(days).unwrap();
            assert_eq!(date.days_since_unix_epoch(), days);
        }
        assert_eq!(CivilDate::MIN.days_since_unix_epoch(), -719_162);
        assert_eq!(CivilDate::MAX.days_since_unix_epoch(), 2_932_896);
        assert_eq!(CivilDate::MAX.next_day(), None);
        assert_eq!(CivilDate::MIN.previous_day(), None);
    }

    #[test]
    fn every_day_of_a_leap_cycle_round_trips() {
        let start = CivilDate::parse("2024-01-01").unwrap();
        let mut date = start;
        for offset in 0..(4 * 366) {
            assert_eq!(
                date.days_since_unix_epoch(),
                start.days_since_unix_epoch() + offset
            );
            date = date.next_day().unwrap();
        }
    }

    #[test]
    fn today_is_plausible() {
        assert!(CivilDate::today_utc() >= CivilDate::parse("2024-01-01").unwrap());
    }
}
