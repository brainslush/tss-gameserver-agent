//! UTC calendar dates without a date library (Howard Hinnant's `days_from_civil` and back).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A UTC date and time of day, to the second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Civil {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

const DAY: u64 = 86_400;

impl Civil {
    /// The UTC calendar time of `t` (times before 1970 count as 1970-01-01).
    pub fn of(t: SystemTime) -> Self {
        let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let tod = secs % DAY;
        let (year, month, day) = civil_from_days(secs / DAY);
        let tod = u32::try_from(tod).unwrap_or(0);
        Self {
            year,
            month,
            day,
            hour: tod / 3600,
            minute: tod / 60 % 60,
            second: tod % 60,
        }
    }

    /// The instant of this UTC calendar time; `None` before 1970 or for a bad date.
    pub fn to_time(self) -> Option<SystemTime> {
        if !(1..=12).contains(&self.month)
            || !(1..=31).contains(&self.day)
            || self.hour > 23
            || self.minute > 59
            || self.second > 59
        {
            return None;
        }
        let days = days_from_civil(self.year, self.month, self.day)?;
        let secs = days * DAY
            + u64::from(self.hour) * 3600
            + u64::from(self.minute) * 60
            + u64::from(self.second);
        Some(UNIX_EPOCH + Duration::from_secs(secs))
    }
}

/// Days since 1970-01-01 to `(year, month, day)`.
fn civil_from_days(days: u64) -> (i64, u32, u32) {
    #[expect(clippy::cast_possible_wrap, reason = "days since 1970 fit in i64")]
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "1..=31, 1..=12"
    )]
    (year, month as u32, day as u32)
}

/// `(year, month, day)` to days since 1970-01-01; `None` before 1970.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<u64> {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * if m > 2 { m - 3 } else { m + 9 } + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u64::try_from(era * 146_097 + doe - 719_468).ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn the_manual_clock_start_is_noon_on_2026_12_04() {
        // 2026-12-04T12:00:00Z
        let t = UNIX_EPOCH + Duration::from_hours(498_996);
        let c = Civil::of(t);
        assert_eq!(
            (c.year, c.month, c.day, c.hour, c.minute, c.second),
            (2026, 12, 4, 12, 0, 0)
        );
        assert_eq!(c.to_time(), Some(t));
    }

    proptest! {
        #[test]
        fn round_trips(secs in 0u64..10_000_000_000) {
            let t = UNIX_EPOCH + Duration::from_secs(secs);
            prop_assert_eq!(Civil::of(t).to_time(), Some(t));
        }
    }
}
