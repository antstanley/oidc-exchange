use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use oidc_exchange_core::domain::{RateLimitDecision, RateLimitKey};
use oidc_exchange_core::error::{Error, Result};
use oidc_exchange_core::ports::RateLimiter;

/// In-process fixed-window limiter. State is bounded by `max_entries`; expired
/// buckets are evicted before every insertion and the oldest live bucket is
/// evicted when capacity is full.
pub struct FixedWindowRateLimiter {
    window: Duration,
    budgets: RateLimitBudgets,
    max_entries: usize,
    clock: Arc<dyn Clock>,
    state: Mutex<HashMap<RateLimitKey, Bucket>>,
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[derive(Clone)]
pub struct TestClock {
    now: Arc<RwLock<Instant>>,
}

impl TestClock {
    pub fn new(now: Instant) -> Self {
        Self {
            now: Arc::new(RwLock::new(now)),
        }
    }

    pub fn advance(&self, duration: Duration) {
        *self.now.write().expect("test clock lock is not poisoned") += duration;
    }
}

impl Clock for TestClock {
    fn now(&self) -> Instant {
        *self.now.read().expect("test clock lock is not poisoned")
    }
}

/// Fixed-window budgets selected by the rate-limit key's scope. A zero budget
/// explicitly disables only that scope.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitBudgets {
    pub per_ip: u64,
    pub per_ip_failures: u64,
    pub per_subject: u64,
    pub per_provider: u64,
}

impl RateLimitBudgets {
    fn for_key(&self, key: &RateLimitKey) -> u64 {
        match key {
            RateLimitKey::ClientAddr(_) => self.per_ip,
            RateLimitKey::ClientAddrFailure(_) => self.per_ip_failures,
            RateLimitKey::Subject { .. } => self.per_subject,
            RateLimitKey::Provider(_) => self.per_provider,
            // The admin plane's budget lives in AdminAuthRateLimiter; routing
            // its key into the exchange window is a wiring bug.
            RateLimitKey::OperatorAuth(_) => unreachable!(
                "the OperatorAuth budget belongs to AdminAuthRateLimiter, not the fixed window"
            ),
        }
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    started_at: Instant,
    consumed: u64,
    /// Units that [`RateLimiter::reserve`] holds for attempts still running.
    /// They outlive the window, because the attempts do: a bucket that holds
    /// any is kept, and a new window keeps them. Holding a unit opens no
    /// window: `started_at` counts from the first unit consumed.
    held: u64,
}

impl FixedWindowRateLimiter {
    pub fn new(window: Duration, budgets: RateLimitBudgets, max_entries: usize) -> Result<Self> {
        Self::with_clock(window, budgets, max_entries, Arc::new(SystemClock))
    }

    pub fn with_clock(
        window: Duration,
        budgets: RateLimitBudgets,
        max_entries: usize,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        if window.is_zero() {
            return Err(Error::ConfigError {
                detail: "rate limit window must be non-zero".to_string(),
            });
        }
        if max_entries == 0 {
            return Err(Error::ConfigError {
                detail: "rate limit max_entries must be non-zero".to_string(),
            });
        }
        Ok(Self {
            window,
            budgets,
            max_entries,
            clock,
            state: Mutex::new(HashMap::new()),
        })
    }

    /// Check against an explicitly supplied instant. This is intentionally public so router
    /// integration tests can exercise the real limiter deterministically without sleeping.
    pub fn check_at(&self, key: &RateLimitKey, now: Instant) -> Result<RateLimitDecision> {
        let budget = self.budgets.for_key(key);
        if budget == 0 {
            return Ok(RateLimitDecision::Allow);
        }

        let mut state = self.lock()?;
        let bucket = self.bucket_at(&mut state, key, now);
        if bucket.consumed == 0 {
            // A window opens with the first unit consumed in it. A bucket that
            // so far only held units for running attempts is older than that,
            // and must not end the lockout early.
            bucket.started_at = now;
        }
        if bucket.consumed < budget {
            bucket.consumed += 1;
            return Ok(RateLimitDecision::Allow);
        }
        Ok(self.deny(bucket, now))
    }

    /// [`RateLimiter::reserve`] at an explicitly supplied instant.
    pub fn reserve_at(&self, key: &RateLimitKey, now: Instant) -> Result<RateLimitDecision> {
        let budget = self.budgets.for_key(key);
        if budget == 0 {
            return Ok(RateLimitDecision::Allow);
        }

        let mut state = self.lock()?;
        let bucket = self.bucket_at(&mut state, key, now);
        if bucket.consumed >= budget {
            return Ok(self.deny(bucket, now));
        }
        if bucket.consumed + bucket.held >= budget {
            // Attempts that are still running may spend the rest. Whether they
            // do is known as soon as they end, so retry soon.
            return Ok(RateLimitDecision::Deny {
                retry_after_secs: 1,
            });
        }
        bucket.held += 1;
        Ok(RateLimitDecision::Allow)
    }

    /// Give back a unit that [`Self::reserve_at`] held.
    pub fn release_unit(&self, key: &RateLimitKey) -> Result<()> {
        if self.budgets.for_key(key) == 0 {
            return Ok(());
        }
        let mut state = self.lock()?;
        if let Some(bucket) = state.get_mut(key) {
            bucket.held = bucket.held.saturating_sub(1);
            if bucket.held == 0 && bucket.consumed == 0 {
                state.remove(key);
            }
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HashMap<RateLimitKey, Bucket>>> {
        self.state.lock().map_err(|_| Error::ConfigError {
            detail: "in-process rate limiter state lock is poisoned".to_string(),
        })
    }

    /// `key`'s bucket for the window that is open at `now`, created or
    /// restarted as needed. Expired buckets that hold nothing are evicted
    /// first, and when the map is full, the oldest bucket, preferring one that
    /// holds nothing.
    fn bucket_at<'a>(
        &self,
        state: &'a mut HashMap<RateLimitKey, Bucket>,
        key: &RateLimitKey,
        now: Instant,
    ) -> &'a mut Bucket {
        let window = self.window;
        let open = |bucket: &Bucket| now.duration_since(bucket.started_at) < window;
        state.retain(|_, bucket| open(bucket) || bucket.held > 0);

        if !state.contains_key(key) && state.len() == self.max_entries {
            let oldest = state
                .iter()
                .min_by_key(|(_, bucket)| (bucket.held > 0, bucket.started_at))
                .map(|(key, _)| key.clone())
                .expect("a full non-empty rate-limit map has an oldest entry");
            state.remove(&oldest);
        }

        let bucket = state.entry(key.clone()).or_insert(Bucket {
            started_at: now,
            consumed: 0,
            held: 0,
        });
        if !open(bucket) {
            bucket.started_at = now;
            bucket.consumed = 0;
        }
        bucket
    }

    /// Whether `key`'s budget is already spent at `now`, consuming nothing and
    /// creating no bucket.
    fn consult_at(&self, key: &RateLimitKey, now: Instant) -> Result<RateLimitDecision> {
        let budget = self.budgets.for_key(key);
        if budget == 0 {
            return Ok(RateLimitDecision::Allow);
        }

        let state = self.lock()?;
        match state.get(key) {
            Some(bucket)
                if bucket.consumed >= budget
                    && now.duration_since(bucket.started_at) < self.window =>
            {
                Ok(self.deny(bucket, now))
            }
            _ => Ok(RateLimitDecision::Allow),
        }
    }

    /// Refuse until the window that `bucket` opened has ended. The seconds are
    /// rounded up, so that a client that waits as long as it is told is not
    /// refused again.
    fn deny(&self, bucket: &Bucket, now: Instant) -> RateLimitDecision {
        let rest = self
            .window
            .saturating_sub(now.duration_since(bucket.started_at));
        let seconds = rest.as_secs() + u64::from(rest.subsec_nanos() > 0);
        RateLimitDecision::Deny {
            retry_after_secs: seconds.max(1),
        }
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.state.lock().unwrap().len()
    }
}

#[async_trait::async_trait]
impl RateLimiter for FixedWindowRateLimiter {
    async fn check_and_consume(&self, key: &RateLimitKey) -> Result<RateLimitDecision> {
        self.check_at(key, self.clock.now())
    }

    async fn check(&self, key: &RateLimitKey) -> Result<RateLimitDecision> {
        self.consult_at(key, self.clock.now())
    }

    async fn consume(&self, key: &RateLimitKey) -> Result<RateLimitDecision> {
        self.check_and_consume(key).await
    }

    async fn reserve(&self, key: &RateLimitKey) -> Result<RateLimitDecision> {
        self.reserve_at(key, self.clock.now())
    }

    async fn release(&self, key: &RateLimitKey) -> Result<()> {
        self.release_unit(key)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use super::{FixedWindowRateLimiter, RateLimitBudgets};
    use oidc_exchange_core::domain::{RateLimitDecision, RateLimitKey};

    fn budgets(budget: u64) -> RateLimitBudgets {
        RateLimitBudgets {
            per_ip: budget,
            per_ip_failures: budget,
            per_subject: budget,
            per_provider: budget,
        }
    }

    fn key(last_octet: u8) -> RateLimitKey {
        RateLimitKey::ClientAddr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet)))
    }

    #[test]
    fn fixed_window_denies_after_budget_and_expires() {
        let limiter = FixedWindowRateLimiter::new(Duration::from_secs(60), budgets(2), 4).unwrap();
        let now = Instant::now();
        assert_eq!(
            limiter.check_at(&key(1), now).unwrap(),
            RateLimitDecision::Allow
        );
        assert_eq!(
            limiter.check_at(&key(1), now).unwrap(),
            RateLimitDecision::Allow
        );
        assert!(matches!(
            limiter.check_at(&key(1), now).unwrap(),
            RateLimitDecision::Deny { .. }
        ));
        assert_eq!(
            limiter
                .check_at(&key(1), now + Duration::from_secs(60))
                .unwrap(),
            RateLimitDecision::Allow
        );
    }

    /// `Retry-After` is the rest of the window rounded up: a client that waits
    /// that long is not refused again.
    #[test]
    fn retry_after_rounds_the_rest_of_the_window_up() {
        let limiter = FixedWindowRateLimiter::new(Duration::from_secs(60), budgets(1), 4).unwrap();
        let start = Instant::now();
        limiter.check_at(&key(1), start).unwrap();
        let denied = limiter
            .check_at(&key(1), start + Duration::from_millis(30_001))
            .unwrap();
        assert_eq!(
            denied,
            RateLimitDecision::Deny {
                retry_after_secs: 30
            }
        );
        let denied = limiter
            .check_at(&key(1), start + Duration::from_secs(30))
            .unwrap();
        assert_eq!(
            denied,
            RateLimitDecision::Deny {
                retry_after_secs: 30
            }
        );
    }

    /// Held units count as spent until they are given back, also across the
    /// end of a window, and a bucket that only held units leaves no entry.
    #[test]
    fn held_units_count_until_they_are_given_back() {
        let limiter = FixedWindowRateLimiter::new(Duration::from_secs(60), budgets(2), 4).unwrap();
        let start = Instant::now();
        let failure = RateLimitKey::ClientAddrFailure(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
        assert_eq!(
            limiter.reserve_at(&failure, start).unwrap(),
            RateLimitDecision::Allow
        );
        assert_eq!(
            limiter.reserve_at(&failure, start).unwrap(),
            RateLimitDecision::Allow
        );
        assert_eq!(
            limiter.reserve_at(&failure, start).unwrap(),
            RateLimitDecision::Deny {
                retry_after_secs: 1
            }
        );

        // One attempt fails, then gives its unit back; the other is still
        // running when the window ends, and still counts in the next one.
        limiter.check_at(&failure, start).unwrap();
        limiter.release_unit(&failure).unwrap();
        let later = start + Duration::from_secs(61);
        assert_eq!(
            limiter.reserve_at(&failure, later).unwrap(),
            RateLimitDecision::Allow
        );
        assert!(matches!(
            limiter.reserve_at(&failure, later).unwrap(),
            RateLimitDecision::Deny { .. }
        ));
        limiter.release_unit(&failure).unwrap();
        limiter.release_unit(&failure).unwrap();
        assert_eq!(limiter.entry_count(), 0);
    }

    /// The window of a failure budget opens with the first failure counted in
    /// it, not with a request that was already running: an attempt held for
    /// most of a window must not shorten the lockout that follows.
    #[test]
    fn a_window_opens_with_its_first_failure_not_with_a_held_unit() {
        let limiter = FixedWindowRateLimiter::new(Duration::from_secs(60), budgets(1), 4).unwrap();
        let start = Instant::now();
        let failure = RateLimitKey::ClientAddrFailure(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
        assert_eq!(
            limiter.reserve_at(&failure, start).unwrap(),
            RateLimitDecision::Allow
        );
        let failed_at = start + Duration::from_secs(50);
        limiter.check_at(&failure, failed_at).unwrap();
        limiter.release_unit(&failure).unwrap();
        assert_eq!(
            limiter.reserve_at(&failure, failed_at).unwrap(),
            RateLimitDecision::Deny {
                retry_after_secs: 60
            }
        );
        assert!(matches!(
            limiter
                .reserve_at(&failure, start + Duration::from_secs(61))
                .unwrap(),
            RateLimitDecision::Deny { .. }
        ));
    }

    #[test]
    fn expired_entries_are_evicted_and_live_entries_are_bounded() {
        let limiter = FixedWindowRateLimiter::new(Duration::from_secs(60), budgets(1), 2).unwrap();
        let now = Instant::now();
        limiter.check_at(&key(1), now).unwrap();
        limiter.check_at(&key(2), now).unwrap();
        limiter.check_at(&key(3), now).unwrap();
        assert_eq!(limiter.entry_count(), 2);
        limiter
            .check_at(&key(4), now + Duration::from_secs(60))
            .unwrap();
        assert_eq!(limiter.entry_count(), 1);
    }

    #[test]
    fn distinct_scope_budgets_are_selected_by_key() {
        let limiter = FixedWindowRateLimiter::new(
            Duration::from_secs(60),
            RateLimitBudgets {
                per_ip: 1,
                per_ip_failures: 2,
                per_subject: 3,
                per_provider: 4,
            },
            8,
        )
        .unwrap();
        let now = Instant::now();
        let keys = [
            (key(1), 1),
            (
                RateLimitKey::ClientAddrFailure(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                2,
            ),
            (RateLimitKey::subject(None, "subject").unwrap(), 3),
            (RateLimitKey::provider("idp").unwrap(), 4),
        ];

        for (key, allowed) in keys {
            for _ in 0..allowed {
                assert_eq!(
                    limiter.check_at(&key, now).unwrap(),
                    RateLimitDecision::Allow
                );
            }
            assert!(matches!(
                limiter.check_at(&key, now).unwrap(),
                RateLimitDecision::Deny { .. }
            ));
        }
    }

    #[test]
    fn consulting_a_budget_neither_consumes_it_nor_opens_a_window() {
        let limiter = FixedWindowRateLimiter::new(Duration::from_secs(60), budgets(1), 4).unwrap();
        let now = Instant::now();
        for _ in 0..3 {
            assert_eq!(
                limiter.consult_at(&key(1), now).unwrap(),
                RateLimitDecision::Allow
            );
        }
        assert_eq!(limiter.entry_count(), 0);

        limiter.check_at(&key(1), now).unwrap();
        assert_eq!(
            limiter
                .consult_at(&key(1), now + Duration::from_secs(20))
                .unwrap(),
            RateLimitDecision::Deny {
                retry_after_secs: 40
            }
        );
        assert_eq!(
            limiter
                .consult_at(&key(1), now + Duration::from_secs(60))
                .unwrap(),
            RateLimitDecision::Allow
        );
    }

    #[test]
    fn zero_scope_budget_disables_only_that_scope() {
        let limiter = FixedWindowRateLimiter::new(
            Duration::from_secs(60),
            RateLimitBudgets {
                per_ip: 1,
                per_ip_failures: 0,
                per_subject: 1,
                per_provider: 1,
            },
            4,
        )
        .unwrap();
        let now = Instant::now();
        let failure_key = RateLimitKey::ClientAddrFailure(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        for _ in 0..3 {
            assert_eq!(
                limiter.check_at(&failure_key, now).unwrap(),
                RateLimitDecision::Allow
            );
            assert_eq!(
                limiter.consult_at(&failure_key, now).unwrap(),
                RateLimitDecision::Allow
            );
        }
        assert_eq!(limiter.entry_count(), 0);
        assert_eq!(
            limiter.check_at(&key(1), now).unwrap(),
            RateLimitDecision::Allow
        );
        assert!(matches!(
            limiter.check_at(&key(1), now).unwrap(),
            RateLimitDecision::Deny { .. }
        ));
    }

    #[test]
    fn client_address_and_failure_scopes_are_independent() {
        let limiter = FixedWindowRateLimiter::new(
            Duration::from_secs(60),
            RateLimitBudgets {
                per_ip: 1,
                per_ip_failures: 1,
                per_subject: 1,
                per_provider: 1,
            },
            4,
        )
        .unwrap();
        let now = Instant::now();
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let request_key = RateLimitKey::ClientAddr(address);
        let failure_key = RateLimitKey::ClientAddrFailure(address);

        assert_eq!(
            limiter.check_at(&request_key, now).unwrap(),
            RateLimitDecision::Allow
        );
        assert_eq!(
            limiter.check_at(&failure_key, now).unwrap(),
            RateLimitDecision::Allow
        );
        assert!(matches!(
            limiter.check_at(&request_key, now).unwrap(),
            RateLimitDecision::Deny { .. }
        ));
        assert!(matches!(
            limiter.check_at(&failure_key, now).unwrap(),
            RateLimitDecision::Deny { .. }
        ));
    }

    #[test]
    fn constructor_rejects_zero_bounds() {
        assert!(FixedWindowRateLimiter::new(Duration::ZERO, budgets(1), 1).is_err());
        assert!(FixedWindowRateLimiter::new(Duration::from_secs(1), budgets(1), 0).is_err());
    }
}
