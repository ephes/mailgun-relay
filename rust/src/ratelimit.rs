//! Volume limits (T11, Rust only): a token bucket per token label and one
//! global bucket. Each bucket holds up to its per-minute rate and refills
//! continuously, so a full bucket allows a burst of that many requests and
//! then that many per minute. A rate of 0 disables the bucket; both are 0
//! by default, so without configuration nothing is limited.
//!
//! The buckets are kept as the generic cell rate algorithm in exact
//! `Duration` arithmetic: each bucket stores the time at which it would be
//! full again. The label map only grows with authenticated labels, which
//! are fixed at startup, so it is bounded by the secrets file.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
struct Rate {
    /// The refill time of one request (60 s / rate).
    interval: Duration,
    /// How far the bucket may run ahead of now: the burst minus one request.
    tolerance: Duration,
}

impl Rate {
    fn per_minute(value: u32) -> Option<Rate> {
        (value > 0).then(|| {
            // Rounded up, so a bucket never refills faster than configured.
            let interval = Duration::from_nanos(60_000_000_000_u64.div_ceil(u64::from(value)));
            Rate {
                interval,
                // About 60 s at most, so no overflow.
                tolerance: interval * (value - 1),
            }
        })
    }

    /// The bucket's next state if one request is taken at `now`, or the
    /// time until it can be.
    fn take(self, full_at: Option<Instant>, now: Instant) -> Result<Instant, Duration> {
        let start = full_at.map_or(now, |at| at.max(now));
        let ahead = start - now;
        if ahead > self.tolerance {
            Err(ahead - self.tolerance)
        } else {
            Ok(start + self.interval)
        }
    }
}

#[derive(Debug, Default)]
struct State {
    global: Option<Instant>,
    labels: HashMap<String, Instant>,
}

#[derive(Debug)]
pub struct RateLimiter {
    per_token: Option<Rate>,
    global: Option<Rate>,
    state: Mutex<State>,
}

impl RateLimiter {
    /// Rates in requests per minute; 0 disables that bucket.
    pub fn new(per_token_per_minute: u32, global_per_minute: u32) -> RateLimiter {
        RateLimiter {
            per_token: Rate::per_minute(per_token_per_minute),
            global: Rate::per_minute(global_per_minute),
            state: Mutex::new(State::default()),
        }
    }

    /// Take one request from the label's bucket and the global bucket, or
    /// from neither: `Err` carries the time until both have room again.
    pub fn check(&self, label: &str, now: Instant) -> Result<(), Duration> {
        if self.per_token.is_none() && self.global.is_none() {
            return Ok(());
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let global = self.global.map(|rate| rate.take(state.global, now));
        let token = self
            .per_token
            .map(|rate| rate.take(state.labels.get(label).copied(), now));
        let wait = [global, token]
            .into_iter()
            .flatten()
            .filter_map(Result::err)
            .max();
        if let Some(wait) = wait {
            return Err(wait);
        }
        if let Some(Ok(full_at)) = global {
            state.global = Some(full_at);
        }
        if let Some(Ok(full_at)) = token {
            match state.labels.get_mut(label) {
                Some(slot) => *slot = full_at,
                None => {
                    state.labels.insert(label.to_owned(), full_at);
                }
            }
        }
        Ok(())
    }
}

/// `Retry-After` in whole seconds, at least 1.
pub fn retry_after_seconds(wait: Duration) -> u64 {
    (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_by_default_values() {
        let limiter = RateLimiter::new(0, 0);
        let now = Instant::now();
        for _ in 0..10_000 {
            assert_eq!(limiter.check("a", now), Ok(()));
        }
        assert!(limiter.state.lock().unwrap().labels.is_empty());
    }

    #[test]
    fn per_token_bucket_refuses_the_third_request_and_not_another_token() {
        let limiter = RateLimiter::new(2, 0);
        let now = Instant::now();
        assert_eq!(limiter.check("a", now), Ok(()));
        assert_eq!(limiter.check("a", now), Ok(()));
        let wait = limiter.check("a", now).unwrap_err();
        assert_eq!(wait, Duration::from_secs(30));
        assert_eq!(limiter.check("b", now), Ok(()));
        // One request per 30 seconds refills.
        assert!(limiter.check("a", now + Duration::from_secs(29)).is_err());
        assert_eq!(limiter.check("a", now + Duration::from_secs(30)), Ok(()));
        assert!(limiter.check("a", now + Duration::from_secs(30)).is_err());
        // Refill is capped at the burst size.
        let later = now + Duration::from_secs(3600);
        assert_eq!(limiter.check("a", later), Ok(()));
        assert_eq!(limiter.check("a", later), Ok(()));
        assert!(limiter.check("a", later).is_err());
    }

    #[test]
    fn global_cap_applies_across_tokens_and_a_refusal_takes_nothing() {
        let limiter = RateLimiter::new(2, 3);
        let now = Instant::now();
        assert_eq!(limiter.check("a", now), Ok(()));
        assert_eq!(limiter.check("a", now), Ok(()));
        // The token bucket is empty: the global bucket keeps its last slot.
        assert!(limiter.check("a", now).is_err());
        assert_eq!(limiter.check("b", now), Ok(()));
        // The global bucket is empty: b's bucket is not charged.
        let wait = limiter.check("b", now).unwrap_err();
        assert_eq!(wait, Duration::from_secs(20));
        let later = now + Duration::from_secs(20);
        assert_eq!(limiter.check("b", later), Ok(()));
    }

    #[test]
    fn global_only() {
        let limiter = RateLimiter::new(0, 1);
        let now = Instant::now();
        assert_eq!(limiter.check("a", now), Ok(()));
        assert_eq!(
            limiter.check("b", now).unwrap_err(),
            Duration::from_secs(60)
        );
        assert!(limiter.state.lock().unwrap().labels.is_empty());
    }

    #[test]
    fn interval_rounds_up_to_whole_nanoseconds() {
        let rate = Rate::per_minute(u32::MAX).unwrap();
        assert_eq!(rate.interval, Duration::from_nanos(14));
        let rate = Rate::per_minute(7).unwrap();
        assert_eq!(rate.interval, Duration::from_nanos(8_571_428_572));
        assert!(Rate::per_minute(0).is_none());
    }

    #[test]
    fn retry_after_rounds_up() {
        assert_eq!(retry_after_seconds(Duration::ZERO), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(30_001)), 31);
        assert_eq!(retry_after_seconds(Duration::from_secs(60)), 60);
    }
}
