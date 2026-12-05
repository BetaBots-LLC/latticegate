//! Wall-clock helpers. Integer arithmetic only.

use latticegate_policy::CivilDate;

use crate::error::CliError;

/// Seconds since the Unix epoch, from the system clock.
pub(crate) fn now() -> i64 {
    use latticegate_jose::Clock;
    latticegate_jose::SystemClock.now()
}

/// `2026-12-04T21:30:00Z` for a Unix time, or the bare number if it is
/// outside the calendar range.
pub(crate) fn format_unix(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    match CivilDate::from_days_since_unix_epoch(days) {
        Some(date) => format!(
            "{date}T{:02}:{:02}:{:02}Z",
            rest / 3600,
            (rest % 3600) / 60,
            rest % 60
        ),
        None => seconds.to_string(),
    }
}

/// Parses a `--date` value: `YYYY-MM-DD`, or `today` (UTC).
pub(crate) fn parse_date(text: Option<&str>) -> Result<CivilDate, CliError> {
    match text {
        None | Some("today") => Ok(CivilDate::today_utc()),
        Some(text) => CivilDate::parse(text).map_err(|error| {
            CliError::usage(format!("invalid --date {text:?}: {error}"))
                .hint("write the date as YYYY-MM-DD, for example --date 2031-01-01")
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_times() {
        assert_eq!(format_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix(1_300_819_380), "2011-03-22T18:43:00Z");
        assert_eq!(format_unix(-1), "1969-12-31T23:59:59Z");
        // Far outside the calendar: no panic, the bare number.
        assert_eq!(format_unix(i64::MAX), i64::MAX.to_string());
        assert_eq!(format_unix(i64::MIN), i64::MIN.to_string());
    }
}
