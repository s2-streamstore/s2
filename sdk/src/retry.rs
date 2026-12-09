use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use rand::{RngExt, rng};
use tokio::time::Instant;

use crate::{
    timer::ReusableSleep,
    types::{ReadRetryPolicy, RetryConfig},
};

/// Maximum `retry-after-ms` floor applied to retry delays (`T3`).
pub(crate) const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);

/// Parse a single `retry-after-ms` header value (`T3`).
///
/// After trimming leading and trailing ASCII spaces and tabs, the value must be one or more ASCII
/// digits. Integers above `60 s` saturate at `60 s` regardless of digit count; values not matching
/// this grammar return `None`.
fn parse_retry_after_ms_value(raw: &str) -> Option<Duration> {
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let delay = match trimmed.parse::<u64>() {
        Ok(ms) => Duration::from_millis(ms).min(MAX_RETRY_AFTER),
        Err(_) => {
            // `trimmed` is verified non-empty ASCII digits, so parse failure is positive overflow;
            // `T3` saturates at `MAX_RETRY_AFTER` (60 s) regardless of digit count.
            MAX_RETRY_AFTER
        }
    };
    Some(delay)
}

/// Parse all `retry-after-ms` header values on a response (`T3`).
///
/// Returns `None` when absent, repeated (`values.len() != 1`), or malformed.
pub(crate) fn parse_retry_after_ms_values(values: &[&str]) -> Option<Duration> {
    let [raw] = values else {
        return None;
    };
    parse_retry_after_ms_value(raw)
}

/// Apply an optional `retry-after-ms` floor to a computed backoff delay (`T3`: raises the delay
/// to at least `min(retry-after-ms, 60 s)`, uncapped by `max_base_delay`).
pub(crate) fn apply_retry_after(backoff: Duration, retry_after: Option<Duration>) -> Duration {
    retry_after.map_or(backoff, |ra| ra.min(MAX_RETRY_AFTER).max(backoff))
}

/// Sleep for a retry delay (`T3`), safely handling extreme durations (such as `Duration::MAX` or
/// `max_base_delay` values beyond `Instant`'s representable range) without panicking or firing
/// early.
///
/// Usable both as a [`Future`] (for unary and append-session retries) and via [`Self::poll`] (for
/// `ReadSession`'s `DriverPhase::Backoff`), cleanly migrating across Tokio runtimes through
/// [`ReusableSleep`].
pub(crate) struct RetrySleep {
    /// `None` when `Instant::now() + delay` overflows `Instant` (an unreachable future deadline
    /// that stays pending until cancelled or aborted).
    deadline: Option<Instant>,
    sleep: ReusableSleep,
}

impl RetrySleep {
    pub(crate) fn new(delay: Duration) -> Self {
        Self {
            deadline: Instant::now().checked_add(delay),
            sleep: ReusableSleep::default(),
        }
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(deadline) = self.deadline else {
            return Poll::Pending;
        };
        self.sleep.poll_until(deadline, cx)
    }

    #[cfg(test)]
    pub(crate) fn is_timer_armed(&self) -> bool {
        self.sleep.is_armed()
    }
}

impl Future for RetrySleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        RetrySleep::poll(&mut self, cx)
    }
}

pub(crate) struct RetryBackoff {
    min_base_delay: Duration,
    max_base_delay: Duration,
    /// `None` for unbounded retries (`T5b`).
    max_retries: Option<u32>,
    cur_retry: u32,
}

impl RetryBackoff {
    pub(crate) fn from_config(config: &RetryConfig) -> Self {
        Self::with_max_retries(config, Some(config.max_retries()))
    }

    pub(crate) fn unbounded(config: &RetryConfig) -> Self {
        Self::with_max_retries(config, None)
    }

    pub(crate) fn for_read(config: &RetryConfig, policy: ReadRetryPolicy) -> Self {
        match policy {
            ReadRetryPolicy::Budgeted => Self::from_config(config),
            ReadRetryPolicy::Unbounded => Self::unbounded(config),
        }
    }

    fn with_max_retries(config: &RetryConfig, max_retries: Option<u32>) -> Self {
        Self {
            min_base_delay: config.min_base_delay(),
            max_base_delay: config.max_base_delay(),
            max_retries,
            cur_retry: 0,
        }
    }

    /// Compute the base delay for `retry_index` (`T3`: `min(min_base_delay * 2^n,
    /// max_base_delay)`).
    fn base_delay_for(&self, retry_index: u32) -> Duration {
        if self.min_base_delay.is_zero() || self.min_base_delay >= self.max_base_delay {
            return self.min_base_delay.min(self.max_base_delay);
        }
        let mut delay = self.min_base_delay;
        for _ in 0..retry_index {
            delay = delay.saturating_mul(2);
            if delay >= self.max_base_delay {
                return self.max_base_delay;
            }
        }
        delay
    }

    pub(crate) fn max_attempts(&self) -> Option<u32> {
        self.max_retries.map(|max| max.saturating_add(1))
    }

    pub(crate) fn remaining(&self) -> Option<u32> {
        self.max_retries
            .map(|max| max.saturating_sub(self.cur_retry))
    }

    pub(crate) fn is_exhausted(&self) -> bool {
        self.max_retries.is_some_and(|max| self.cur_retry >= max)
    }

    pub(crate) fn reset(&mut self) {
        self.cur_retry = 0;
    }

    /// 1-based attempt number for the current try (1 on initial try, 2 on first retry, etc.).
    pub(crate) fn attempt_number(&self) -> u32 {
        self.cur_retry.saturating_add(1)
    }
}

impl Iterator for RetryBackoff {
    type Item = Duration;

    fn next(&mut self) -> Option<Self::Item> {
        if self.is_exhausted() {
            return None;
        }
        let base_delay = self.base_delay_for(self.cur_retry);
        self.cur_retry = self.cur_retry.saturating_add(1);
        Some(jittered_delay(base_delay))
    }
}

fn jittered_delay(base_delay: Duration) -> Duration {
    let jitter =
        Duration::try_from_secs_f64(base_delay.as_secs_f64() * rng().random_range(0.0..=1.0))
            .unwrap_or(Duration::MAX);
    base_delay.saturating_add(jitter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rstest::rstest]
    #[case::budgeted_cap_1s(7, Duration::from_secs(1), true)]
    #[case::unbounded_zero_budget(1, Duration::from_secs(1), false)]
    #[case::unbounded_cap_7s(2, Duration::from_secs(7), false)]
    fn backoff_ramps_and_caps_with_jitter(
        #[case] max_attempts: u32,
        #[case] max_base_delay: Duration,
        #[case] budgeted: bool,
    ) {
        let min = Duration::from_millis(100);
        let config = RetryConfig::new()
            .with_max_attempts(max_attempts)
            .with_min_base_delay(min)
            .with_max_base_delay(max_base_delay);
        let mut backoff = RetryBackoff::for_read(
            &config,
            if budgeted {
                ReadRetryPolicy::Budgeted
            } else {
                ReadRetryPolicy::Unbounded
            },
        );

        if budgeted {
            assert_eq!(backoff.attempt_number(), 1);
            assert_eq!(backoff.remaining(), Some(max_attempts - 1));
            assert!(backoff.next().is_some());
            assert_eq!(backoff.attempt_number(), 2);
            backoff.reset();
            assert_eq!(backoff.attempt_number(), 1);
            assert_eq!(backoff.remaining(), Some(max_attempts - 1));

            let delays: Vec<_> = backoff.by_ref().collect();
            assert_eq!(delays.len(), (max_attempts - 1) as usize);
            assert!(backoff.is_exhausted());
            for (i, d) in delays.into_iter().enumerate() {
                let expected = min.saturating_mul(2u32.pow(i as u32)).min(max_base_delay);
                assert!(d >= expected && d <= expected * 2, "step {i}: {d:?}");
            }
        } else {
            // Unbounded ignores max_attempts, never exhausts, and ramps + caps normally.
            assert_eq!(backoff.remaining(), None);
            assert!(!backoff.is_exhausted());
            for i in 0..8u32 {
                let expected = min.saturating_mul(2u32.pow(i)).min(max_base_delay);
                let d = backoff.next().expect("unbounded backoff never exhausts");
                assert!(d >= expected && d <= expected * 2, "step {i}: {d:?}");
            }
            assert!(!backoff.is_exhausted());
            assert_eq!(backoff.remaining(), None);
            assert_eq!(backoff.attempt_number(), 9);

            backoff.reset();
            let after_reset = backoff.next().expect("unbounded backoff after reset");
            assert!(after_reset >= min && after_reset <= min * 2);
        }
    }

    #[test]
    fn base_delay_reaches_max_past_32_retries() {
        let config = RetryConfig::new()
            .with_min_base_delay(Duration::from_nanos(10))
            .with_max_base_delay(Duration::from_secs(60));
        let backoff = RetryBackoff::from_config(&config);
        // 10ns * 2^32 = ~42.95s < 60s; retry 33 must double past 2^32 and hit 60s cap.
        assert_eq!(backoff.base_delay_for(33), Duration::from_secs(60));
        assert_eq!(backoff.base_delay_for(u32::MAX), Duration::from_secs(60));
    }

    // spec: r1 T3
    #[tokio::test(start_paused = true)]
    async fn retry_sleep_preserves_full_delay_beyond_far_future() {
        use futures_util::poll;

        assert!(poll!(std::pin::pin!(RetrySleep::new(Duration::ZERO))).is_ready());

        // 1_000_000_000_000 ms (~31.7 years) exceeds Tokio's 30-year `far_future` fallback and
        // must wait the full duration without firing early.
        let thirty_years = Duration::from_secs(86_400 * 365 * 30);
        let total = Duration::from_millis(1_000_000_000_000);
        let remainder = total - thirty_years;
        let mut sleep = std::pin::pin!(RetrySleep::new(total));

        assert!(poll!(sleep.as_mut()).is_pending());

        tokio::time::advance(thirty_years).await;
        assert!(
            poll!(sleep.as_mut()).is_pending(),
            "T3: sleep must not fire early at 30 years"
        );

        tokio::time::advance(remainder - Duration::from_secs(1)).await;
        assert!(
            poll!(sleep.as_mut()).is_pending(),
            "T3: sleep must wait the full remaining delay"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            poll!(sleep.as_mut()).is_ready(),
            "T3: sleep must complete once the full delay elapses"
        );

        // Jumping across the entire duration at once (e.g. a paused read session resumed after
        // the full delay) completes immediately.
        let mut jump_sleep = std::pin::pin!(RetrySleep::new(total));
        assert!(poll!(jump_sleep.as_mut()).is_pending());
        tokio::time::advance(total).await;
        assert!(
            poll!(jump_sleep.as_mut()).is_ready(),
            "T3: single jump past full delay must complete immediately"
        );

        // Extreme `Duration::MAX` overflows `Instant + Duration`, must not panic, and stays
        // pending indefinitely until cancelled or aborted.
        let mut extreme = std::pin::pin!(RetrySleep::new(Duration::MAX));
        assert!(poll!(extreme.as_mut()).is_pending());
        tokio::time::advance(thirty_years).await;
        assert!(poll!(extreme.as_mut()).is_pending());
    }

    // spec: r1 T3
    #[test]
    fn apply_retry_after_caps_hint_at_60s_without_capping_backoff() {
        assert_eq!(
            apply_retry_after(Duration::from_millis(50), None),
            Duration::from_millis(50)
        );
        assert_eq!(
            apply_retry_after(Duration::from_millis(200), Some(Duration::from_millis(50))),
            Duration::from_millis(200)
        );
        assert_eq!(
            apply_retry_after(Duration::from_millis(10), Some(Duration::from_millis(160))),
            Duration::from_millis(160)
        );
        assert_eq!(
            apply_retry_after(Duration::from_millis(10), Some(Duration::from_secs(120))),
            MAX_RETRY_AFTER
        );
        // If configured backoff itself exceeds 60 s, the capped hint does not shrink backoff.
        assert_eq!(
            apply_retry_after(Duration::from_secs(120), Some(Duration::from_secs(300))),
            Duration::from_secs(120)
        );
    }
}
