//! The rate-limit port: bounded budgets over [`RateLimitKey`]s.
//!
//! Two consumption shapes coexist because budgets meter two things:
//!
//! - *Requests* (the exchange plane's per-IP, per-subject and per-provider
//!   budgets): every attempt draws down the budget, so
//!   [`RateLimiter::check_and_consume`] decides and consumes in one step.
//! - *Failed authentications only* (the admin plane's operator budget and the
//!   exchange plane's per-IP failure budget): callers consult
//!   [`RateLimiter::check`] before evaluating a credential — consuming
//!   nothing — and draw down a unit only when the attempt fails.
//!
//! A caller that runs attempts in parallel uses [`RateLimiter::reserve`]
//! instead of `check`, so that attempts which are still running count against
//! the failure budget, and [`RateLimiter::release`] when each one ends.

use async_trait::async_trait;

use crate::domain::{RateLimitDecision, RateLimitKey};
use crate::error::Result;

/// A bounded rate-limit budget over [`RateLimitKey`]s.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    /// Decide and consume in one step: every call draws down `key`'s budget.
    async fn check_and_consume(&self, key: &RateLimitKey) -> Result<RateLimitDecision>;

    /// Consult whether `key` is currently locked out, consuming nothing.
    /// `Deny { retry_after_secs }` means locked out for at least that many
    /// seconds; `Allow` means the key may proceed to whatever follows the
    /// consultation (credential evaluation, request handling).
    async fn check(&self, key: &RateLimitKey) -> Result<RateLimitDecision>;

    /// Consume one unit from `key`'s budget — called only when an attempt
    /// *fails* — returning `Deny` once the consumption trips lockout.
    async fn consume(&self, key: &RateLimitKey) -> Result<RateLimitDecision>;

    /// Like [`Self::check`], and if it allows, hold one unit of `key`'s budget
    /// for an attempt whose outcome is not known yet. Units that are held count
    /// as spent, so `Deny` also means that the failures already counted and
    /// the attempts still running would together spend the budget. Every
    /// `Allow` must be followed by exactly one [`Self::release`] once the
    /// attempt has ended, after [`Self::consume`] if it failed.
    ///
    /// The default only consults, like `check`, and holds nothing: parallel
    /// attempts can then spend more than the budget before their failures are
    /// counted.
    async fn reserve(&self, key: &RateLimitKey) -> Result<RateLimitDecision> {
        self.check(key).await
    }

    /// Give back a unit that [`Self::reserve`] held. The default does nothing.
    async fn release(&self, key: &RateLimitKey) -> Result<()> {
        let _ = key;
        Ok(())
    }
}
