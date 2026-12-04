//! How long to wait before reconnecting, and the agent's other connection timings.

use std::time::Duration;

/// Every wait and limit of the connection, in one place so tests can shrink them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timings {
    /// First reconnect ceiling; doubles per failed attempt.
    pub backoff_base: Duration,
    /// Largest reconnect ceiling.
    pub backoff_max: Duration,
    /// A connection authenticated this long counts as healthy: the backoff starts over.
    pub stable_after: Duration,
    /// Wait after tss-page refused the version or the signature.
    pub refused_retry: Duration,
    /// Longest wait from connecting to `Welcome`.
    pub handshake_timeout: Duration,
    /// How often the agent pings.
    pub ping_every: Duration,
    /// Nothing received for this long: the connection is dead.
    pub silence_limit: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            stable_after: Duration::from_secs(30),
            refused_retry: Duration::from_secs(600),
            handshake_timeout: Duration::from_secs(10),
            ping_every: Duration::from_secs(30),
            silence_limit: Duration::from_secs(60),
        }
    }
}

/// Exponential backoff with full jitter.
#[derive(Clone, Debug)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    attempt: u32,
}

impl Backoff {
    #[must_use]
    pub const fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            attempt: 0,
        }
    }

    /// The next wait: `unit` (in `[0, 1)`) times the current ceiling, which doubles each
    /// call up to `max`.
    pub fn next_delay(&mut self, unit: f64) -> Duration {
        let factor = 2u32.saturating_pow(self.attempt);
        let ceiling = self.base.saturating_mul(factor).min(self.max);
        self.attempt = self.attempt.saturating_add(1).min(32);
        ceiling.mul_f64(unit.clamp(0.0, 1.0))
    }

    pub const fn reset(&mut self) {
        self.attempt = 0;
    }
}

/// A random number in `[0, 1)` for the jitter; `0.5` if the system has no randomness.
#[must_use]
pub fn jitter_unit() -> f64 {
    getrandom::u32().map_or(0.5, |n| f64::from(n) / (f64::from(u32::MAX) + 1.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const ALMOST_ONE: f64 = 0.999_999;

    fn rounded_secs(d: Duration) -> u64 {
        (d + Duration::from_millis(500)).as_secs()
    }

    fn backoff() -> Backoff {
        Backoff::new(Duration::from_secs(1), Duration::from_secs(60))
    }

    #[test]
    fn ceiling_doubles_then_caps() {
        let mut b = backoff();
        let secs: Vec<u64> = (0..8)
            .map(|_| rounded_secs(b.next_delay(ALMOST_ONE)))
            .collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 32, 60, 60]);
    }

    #[test]
    fn reset_starts_over() {
        let mut b = backoff();
        for _ in 0..5 {
            b.next_delay(ALMOST_ONE);
        }
        b.reset();
        assert_eq!(rounded_secs(b.next_delay(ALMOST_ONE)), 1);
    }

    #[test]
    fn zero_unit_is_zero() {
        assert_eq!(backoff().next_delay(0.0), Duration::ZERO);
    }

    #[test]
    fn defaults_match_the_design() {
        let t = Timings::default();
        assert_eq!(t.backoff_base, Duration::from_secs(1));
        assert_eq!(t.backoff_max, Duration::from_secs(60));
        assert_eq!(t.stable_after, Duration::from_secs(30));
        assert_eq!(t.refused_retry, Duration::from_secs(600));
        assert_eq!(t.handshake_timeout, Duration::from_secs(10));
        assert_eq!(t.ping_every, Duration::from_secs(30));
        assert_eq!(t.silence_limit, Duration::from_secs(60));
    }

    #[test]
    fn jitter_unit_is_in_range() {
        for _ in 0..100 {
            let u = jitter_unit();
            assert!((0.0..1.0).contains(&u));
        }
    }

    proptest! {
        #[test]
        fn never_above_max(units in proptest::collection::vec(0.0f64..1.0, 0..100)) {
            let mut b = backoff();
            for u in units {
                prop_assert!(b.next_delay(u) <= Duration::from_secs(60));
            }
        }
    }
}
