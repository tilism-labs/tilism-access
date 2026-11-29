//! Times and lengths of time as the owner reads them. A certificate holds its times as seconds since 1970, and the
//! decoder has no clock and no time library, so the calendar is worked out here.

use crate::text::{Text, escape};

/// The last second that [`format`] writes with a 4-digit year: 9999-12-31 23:59:59 UTC.
pub(crate) const MAX_SECONDS: u64 = 253_402_300_799;

const SECONDS_PER_DAY: u64 = 86_400;

/// `seconds` since 1970 as `YYYY-MM-DD HH:MM:SS UTC`. Past [`MAX_SECONDS`] the year has more than 4 digits, and the
/// callers refuse such a time before they write it.
pub(crate) fn format(seconds: u64) -> String {
    format!("{}:{:02} UTC", format_to_minute(seconds), seconds % 60)
}

/// `seconds` since 1970 as `YYYY-MM-DD HH:MM` in UTC, with no zone, which [`format`] and [`end_time`] each complete,
/// with the same limit as [`format`].
fn format_to_minute(seconds: u64) -> String {
    let (year, month, day) = civil(seconds / SECONDS_PER_DAY);
    let in_day = seconds % SECONDS_PER_DAY;
    let (hour, minute) = (in_day / 3600, in_day % 3600 / 60);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

/// An end time of a document as the client strings' `expires` slot holds it, `YYYY-MM-DD HH:MM UTC` (pkg/texts/doc.go),
/// or as [`signed_moment`] writes a time that [`format`] cannot, such as a delegation's expiry in a grants document,
/// which the format does not hold to the year 9999. The zone is in the value because an app shows the sentence as the
/// decoder writes it, and an owner in another zone would otherwise read the end hours off.
pub(crate) fn end_time(seconds: i64) -> Text {
    match u64::try_from(seconds) {
        Ok(seconds) if seconds <= MAX_SECONDS => {
            escape(&format!("{} UTC", format_to_minute(seconds)))
        }
        _ => signed_moment(seconds),
    }
}

/// The year, month and day of the day number `days` since 1970-01-01, in the proleptic Gregorian calendar. It is
/// Howard Hinnant's `civil_from_days`, which counts from 0000-03-01 so that the leap day is the last of its year.
fn civil(days: u64) -> (u64, u64, u64) {
    const DAYS_TO_1970_FROM_0000_03_01: u64 = 719_468;
    const DAYS_PER_ERA: u64 = 146_097;
    let shifted = days + DAYS_TO_1970_FROM_0000_03_01;
    let (era, day_of_era) = (shifted / DAYS_PER_ERA, shifted % DAYS_PER_ERA);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let year_from_march = year_of_era + era * 400;
    // January and February belong to the next calendar year.
    if month_from_march < 10 {
        (year_from_march, month_from_march + 3, day)
    } else {
        (year_from_march + 1, month_from_march - 9, day)
    }
}

/// A time of a document as the owner reads it. Documents may hold a time up to 2^53 - 1, past the last second that
/// [`format`] writes, and such a time is shown as the seconds with a note, because refusing it would refuse a document
/// that the spec calls legal.
pub(crate) fn moment(seconds: u64) -> Text {
    if seconds <= MAX_SECONDS {
        escape(&format(seconds))
    } else {
        escape(&format!("{seconds} s after 1970, past the year 9999"))
    }
}

/// [`moment`] for a time that a document may write below 0, as readauth.md allows the times of a token, and which is
/// shown as the seconds before 1970 for the same reason.
pub(crate) fn signed_moment(seconds: i64) -> Text {
    match u64::try_from(seconds) {
        Ok(seconds) => moment(seconds),
        Err(_) => escape(&format!("{} s before 1970", seconds.unsigned_abs())),
    }
}

/// A length of time in whole units, largest first, such as `1 day 2 hours`. A unit that is 0 is left out, so 0 seconds
/// is the empty text, which callers never ask for because a certificate ends after it starts.
pub(crate) fn duration(mut seconds: u64) -> String {
    const UNITS: [(u64, &str); 4] = [
        (SECONDS_PER_DAY, "day"),
        (3600, "hour"),
        (60, "minute"),
        (1, "second"),
    ];
    let mut parts = Vec::new();
    for (size, name) in UNITS {
        let count = seconds / size;
        seconds %= size;
        if count > 0 {
            let plural = if count == 1 { "" } else { "s" };
            parts.push(format!("{count} {name}{plural}"));
        }
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_writes_the_calendar_of_known_instants() {
        let cases = [
            (0, "1970-01-01 00:00:00 UTC"),
            (951_782_400, "2000-02-29 00:00:00 UTC"),
            (951_868_800, "2000-03-01 00:00:00 UTC"),
            (1_700_000_000, "2023-11-14 22:13:20 UTC"),
            (4_107_542_399, "2100-02-28 23:59:59 UTC"),
            (4_107_542_400, "2100-03-01 00:00:00 UTC"),
            (MAX_SECONDS, "9999-12-31 23:59:59 UTC"),
        ];
        for (seconds, want) in cases {
            assert_eq!(format(seconds), want, "{seconds}");
        }
    }

    #[test]
    fn duration_names_every_unit_that_is_not_0() {
        let cases = [
            (1, "1 second"),
            (60, "1 minute"),
            (660, "11 minutes"),
            (12 * 3600, "12 hours"),
            (94_608_000, "1095 days"),
            (90_061, "1 day 1 hour 1 minute 1 second"),
        ];
        for (seconds, want) in cases {
            assert_eq!(duration(seconds), want, "{seconds}");
        }
    }
}
