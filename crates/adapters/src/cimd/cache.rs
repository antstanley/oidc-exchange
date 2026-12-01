//! Bounded in-memory CIMD cache with per-key single-flight and a global
//! fetch-concurrency cap.
//!
//! - Stores only validated `Arc<ClientMetadataDocument>`s, keyed by the exact
//!   `client_id` string, up to `max_entries`. Every insert purges expired
//!   entries first and, if still full, evicts the least-recently-used entry
//!   (ties broken by earliest `expires_at`, then key). No negative cache: a
//!   failed fetch neither populates, evicts, nor extends an entry.
//! - Concurrent cold lookups for one key coalesce behind a single-flight
//!   gate: one leader fetches, every waiter receives the leader's outcome
//!   (document or the same rejection). A dropped (cancelled) leader removes
//!   its in-flight entry via a drop guard; its waiters then retry.
//! - [`MAX_CONCURRENT_CIMD_FETCHES`] caps outbound fetches across keys.
//! - One `budget` (`timeout_ms`) covers the single-flight wait, the permit
//!   wait, and the fetch; expiry anywhere is
//!   [`CimdRejectionReason::Timeout`].
//!
//! Only `std::sync::Mutex` guards are used, each held for a short
//! synchronous critical section and never across an `.await`.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use oidc_exchange_core::domain::{CimdRejection, CimdRejectionReason, ClientMetadataDocument};
use reqwest::header::{HeaderMap, CACHE_CONTROL};
use tokio::sync::{watch, Semaphore};
use tokio::time::Instant;

/// Global cap on concurrent outbound CIMD fetches across distinct keys.
pub const MAX_CONCURRENT_CIMD_FETCHES: usize = 32;

/// The outcome a single-flight leader shares with its waiters.
pub type CimdFetchOutcome = Result<Arc<ClientMetadataDocument>, CimdRejection>;

/// What a successful fetch hands the cache: the validated document and how
/// long it may be stored (`None` = do not cache).
pub struct FetchedDocument {
    pub document: ClientMetadataDocument,
    pub ttl: Option<Duration>,
}

/// The storage TTL a response's `Cache-Control` header(s) permit, clamped to
/// `max_ttl` (RFC 9111 subset; directive names case-insensitive, `max-age`
/// optionally quoted):
///
/// - `no-store`, `no-cache`, `private`, `max-age=0`, an unparseable
///   `max-age`, or a non-UTF-8 header value → `None` (do not cache);
/// - otherwise `min(max_age.unwrap_or(max_ttl), max_ttl)`, taking the
///   smallest of several `max-age` directives. `s-maxage`, `Expires`, and
///   `Age` are ignored.
pub fn cache_ttl_from_headers(headers: &HeaderMap, max_ttl: Duration) -> Option<Duration> {
    let mut max_age: Option<u64> = None;
    for value in headers.get_all(CACHE_CONTROL) {
        let value = value.to_str().ok()?;
        for directive in value.split(',') {
            let directive = directive.trim();
            if directive.is_empty() {
                continue;
            }
            let (name, argument) = match directive.split_once('=') {
                Some((name, argument)) => (name.trim(), Some(argument.trim())),
                None => (directive, None),
            };
            let name = name.to_ascii_lowercase();
            match name.as_str() {
                "no-store" | "no-cache" | "private" => return None,
                "max-age" => {
                    let raw = argument?;
                    let raw = raw
                        .strip_prefix('"')
                        .and_then(|r| r.strip_suffix('"'))
                        .unwrap_or(raw);
                    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    // Digits-only but too large for u64: saturate (the clamp
                    // below bounds it anyway).
                    let seconds = raw.parse::<u64>().unwrap_or(u64::MAX);
                    max_age = Some(max_age.map_or(seconds, |current| current.min(seconds)));
                }
                _ => {}
            }
        }
    }
    let ttl = match max_age {
        Some(0) => return None,
        Some(seconds) => Duration::from_secs(seconds).min(max_ttl),
        None => max_ttl,
    };
    (!ttl.is_zero()).then_some(ttl)
}

struct CacheEntry {
    document: Arc<ClientMetadataDocument>,
    expires_at: Instant,
    last_accessed: Instant,
}

struct InFlight {
    id: u64,
    outcome: watch::Receiver<Option<CimdFetchOutcome>>,
}

/// The bounded CIMD document cache and single-flight coordinator.
pub struct CimdCache {
    max_entries: usize,
    entries: Mutex<HashMap<String, CacheEntry>>,
    in_flight: Mutex<HashMap<String, InFlight>>,
    next_flight_id: Mutex<u64>,
    permits: Semaphore,
}

impl std::fmt::Debug for CimdCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CimdCache")
            .field("max_entries", &self.max_entries)
            .field("len", &self.len())
            .field("in_flight", &self.in_flight_len())
            .finish()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Removes this leader's in-flight entry on every exit path, including
/// cancellation (the leader future being dropped mid-fetch).
struct InFlightGuard<'a> {
    cache: &'a CimdCache,
    key: &'a str,
    id: u64,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut in_flight = lock(&self.cache.in_flight);
        if in_flight.get(self.key).is_some_and(|f| f.id == self.id) {
            in_flight.remove(self.key);
        }
    }
}

enum Role {
    Leader(watch::Sender<Option<CimdFetchOutcome>>, u64),
    Waiter(watch::Receiver<Option<CimdFetchOutcome>>),
}

impl CimdCache {
    /// An empty cache bounded to `max_entries` (at least 1).
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            next_flight_id: Mutex::new(0),
            permits: Semaphore::new(MAX_CONCURRENT_CIMD_FETCHES),
        }
    }

    /// Number of stored entries (fresh or not yet purged).
    pub fn len(&self) -> usize {
        lock(&self.entries).len()
    }

    /// `true` when nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of keys with a fetch currently in flight.
    pub fn in_flight_len(&self) -> usize {
        lock(&self.in_flight).len()
    }

    /// Whether `key` is stored (fresh or expired-but-unpurged).
    pub fn contains(&self, key: &str) -> bool {
        lock(&self.entries).contains_key(key)
    }

    /// The fresh (`now < expires_at`) document for `key`, refreshing its
    /// `last_accessed`. Expired entries are left for the next insert to purge.
    pub fn get_fresh(&self, key: &str) -> Option<Arc<ClientMetadataDocument>> {
        let now = Instant::now();
        let mut entries = lock(&self.entries);
        let entry = entries.get_mut(key)?;
        if now >= entry.expires_at {
            return None;
        }
        entry.last_accessed = now;
        Some(Arc::clone(&entry.document))
    }

    /// Store `document` under `key` for `ttl`: purge expired entries, evict
    /// the LRU entry if still full (and `key` is new), then insert.
    pub fn insert(&self, key: &str, document: Arc<ClientMetadataDocument>, ttl: Duration) {
        let now = Instant::now();
        let mut entries = lock(&self.entries);
        entries.retain(|_, entry| entry.expires_at > now);
        if !entries.contains_key(key) && entries.len() >= self.max_entries {
            let victim = entries
                .iter()
                .min_by(|(ka, a), (kb, b)| {
                    a.last_accessed
                        .cmp(&b.last_accessed)
                        .then(a.expires_at.cmp(&b.expires_at))
                        .then(ka.cmp(kb))
                })
                .map(|(k, _)| k.clone());
            if let Some(victim) = victim {
                entries.remove(&victim);
            }
        }
        entries.insert(
            key.to_string(),
            CacheEntry {
                document,
                expires_at: now + ttl,
                last_accessed: now,
            },
        );
        assert!(
            entries.len() <= self.max_entries,
            "CIMD cache exceeded max_cache_entries"
        );
    }

    fn join_or_lead(&self, key: &str) -> Role {
        let mut in_flight = lock(&self.in_flight);
        if let Some(flight) = in_flight.get(key) {
            return Role::Waiter(flight.outcome.clone());
        }
        let id = {
            let mut next = lock(&self.next_flight_id);
            *next = next.wrapping_add(1);
            *next
        };
        let (sender, receiver) = watch::channel(None);
        in_flight.insert(
            key.to_string(),
            InFlight {
                id,
                outcome: receiver,
            },
        );
        Role::Leader(sender, id)
    }

    /// Resolve `key` through the cache within one `budget`: a fresh hit
    /// returns immediately; otherwise join an in-flight fetch for `key` (and
    /// share its outcome) or lead one — acquire a concurrency permit,
    /// re-check freshness, run `fetch`, store a cacheable success, and
    /// publish the outcome to every waiter. Budget expiry anywhere is
    /// `timeout`.
    pub async fn get_or_fetch<F, Fut>(
        &self,
        key: &str,
        budget: Duration,
        fetch: F,
    ) -> CimdFetchOutcome
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<FetchedDocument, CimdRejection>>,
    {
        if let Some(hit) = self.get_fresh(key) {
            return Ok(hit);
        }
        match tokio::time::timeout(budget, self.coalesced(key, fetch)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(CimdRejection::new(
                CimdRejectionReason::Timeout,
                format!(
                    "CIMD resolution exceeded the {}ms budget",
                    budget.as_millis()
                ),
            )),
        }
    }

    async fn coalesced<F, Fut>(&self, key: &str, fetch: F) -> CimdFetchOutcome
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<FetchedDocument, CimdRejection>>,
    {
        let mut fetch = Some(fetch);
        loop {
            match self.join_or_lead(key) {
                Role::Waiter(mut receiver) => {
                    // `Err` means the leader was dropped without an outcome
                    // (cancelled): its guard has cleared the entry, so loop
                    // and lead (or join) a fresh fetch.
                    let shared = receiver
                        .wait_for(Option::is_some)
                        .await
                        .ok()
                        .and_then(|outcome| outcome.clone());
                    if let Some(outcome) = shared {
                        return outcome;
                    }
                    if let Some(hit) = self.get_fresh(key) {
                        return Ok(hit);
                    }
                }
                Role::Leader(sender, id) => {
                    let _guard = InFlightGuard {
                        cache: self,
                        key,
                        id,
                    };
                    let Some(fetch) = fetch.take() else {
                        // Unreachable: a caller leads at most once, because a
                        // leader always returns. Fail closed regardless.
                        return Err(CimdRejection::new(
                            CimdRejectionReason::FetchFailed,
                            "CIMD single-flight state error",
                        ));
                    };
                    let outcome = self.lead(key, fetch).await;
                    sender.send_replace(Some(outcome.clone()));
                    return outcome;
                }
            }
        }
    }

    async fn lead<F, Fut>(&self, key: &str, fetch: F) -> CimdFetchOutcome
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<FetchedDocument, CimdRejection>>,
    {
        let _permit = self.permits.acquire().await.map_err(|_| {
            CimdRejection::new(CimdRejectionReason::FetchFailed, "CIMD fetch gate closed")
        })?;
        if let Some(hit) = self.get_fresh(key) {
            return Ok(hit);
        }
        let fetched = fetch().await?;
        let document = Arc::new(fetched.document);
        if let Some(ttl) = fetched.ttl {
            self.insert(key, Arc::clone(&document), ttl);
        }
        Ok(document)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use oidc_exchange_core::domain::validate_cimd_document;
    use reqwest::header::HeaderValue;

    fn key(i: usize) -> String {
        format!("https://client{i}.example.com/metadata.json")
    }

    fn doc_for(client_id: &str) -> ClientMetadataDocument {
        let body = serde_json::json!({
            "client_id": client_id,
            "redirect_uris": ["https://client.example.com/cb"],
        });
        validate_cimd_document(client_id, body.to_string().as_bytes()).expect("valid fixture")
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for value in values {
            map.append(CACHE_CONTROL, HeaderValue::from_str(value).expect("header"));
        }
        map
    }

    const FIVE_MIN: Duration = Duration::from_secs(300);

    #[test]
    fn cache_control_max_age_is_honoured_and_clamped() {
        assert_eq!(
            cache_ttl_from_headers(&headers(&["max-age=30"]), FIVE_MIN),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            cache_ttl_from_headers(&headers(&["public, max-age=3600"]), FIVE_MIN),
            Some(FIVE_MIN)
        );
        assert_eq!(
            cache_ttl_from_headers(&headers(&["Max-Age=\"45\""]), FIVE_MIN),
            Some(Duration::from_secs(45))
        );
        assert_eq!(
            cache_ttl_from_headers(&headers(&["max-age=120", "max-age=60"]), FIVE_MIN),
            Some(Duration::from_secs(60)),
            "the smallest of several max-age directives wins"
        );
        assert_eq!(
            cache_ttl_from_headers(&headers(&["max-age=99999999999999999999999"]), FIVE_MIN),
            Some(FIVE_MIN)
        );
        assert_eq!(
            cache_ttl_from_headers(&headers(&[]), FIVE_MIN),
            Some(FIVE_MIN)
        );
        assert_eq!(
            cache_ttl_from_headers(&headers(&["public, s-maxage=1"]), FIVE_MIN),
            Some(FIVE_MIN),
            "s-maxage is ignored"
        );
    }

    #[test]
    fn cache_control_refusals_skip_the_cache() {
        for value in [
            "no-store",
            "No-Cache",
            "private",
            "private=\"set-cookie\"",
            "public, max-age=0",
            "max-age=abc",
            "max-age=-1",
            "max-age=",
            "max-age",
            "max-age=1.5",
            "max-age=60, no-store",
        ] {
            assert_eq!(
                cache_ttl_from_headers(&headers(&[value]), FIVE_MIN),
                None,
                "{value:?} must not be cached"
            );
        }
        assert_eq!(
            cache_ttl_from_headers(&headers(&["max-age=60", "no-cache"]), FIVE_MIN),
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_entries_hit_and_expired_entries_miss() {
        let cache = CimdCache::new(4);
        let k = key(0);
        cache.insert(&k, Arc::new(doc_for(&k)), Duration::from_secs(30));
        assert!(cache.get_fresh(&k).is_some());
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(cache.get_fresh(&k).is_some());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(cache.get_fresh(&k).is_none(), "now >= expires_at is stale");
    }

    #[tokio::test(start_paused = true)]
    async fn insert_purges_expired_entries_before_evicting_lru() {
        let cache = CimdCache::new(3);
        let (a, b, c, d) = (key(1), key(2), key(3), key(4));
        cache.insert(&a, Arc::new(doc_for(&a)), Duration::from_secs(300));
        tokio::time::advance(Duration::from_secs(1)).await;
        cache.insert(&b, Arc::new(doc_for(&b)), Duration::from_secs(5));
        tokio::time::advance(Duration::from_secs(1)).await;
        cache.insert(&c, Arc::new(doc_for(&c)), Duration::from_secs(300));
        tokio::time::advance(Duration::from_secs(10)).await;
        // b expired; a is LRU but must survive because an expired entry exists.
        cache.insert(&d, Arc::new(doc_for(&d)), Duration::from_secs(300));
        assert!(cache.contains(&a) && cache.contains(&c) && cache.contains(&d));
        assert!(!cache.contains(&b));
        assert_eq!(cache.len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn insert_evicts_the_least_recently_used_when_full() {
        let cache = CimdCache::new(3);
        let keys: Vec<String> = (10..14).map(key).collect();
        for k in &keys[..3] {
            cache.insert(k, Arc::new(doc_for(k)), Duration::from_secs(300));
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        // Touch the oldest so the middle one becomes LRU.
        assert!(cache.get_fresh(&keys[0]).is_some());
        tokio::time::advance(Duration::from_secs(1)).await;
        cache.insert(
            &keys[3],
            Arc::new(doc_for(&keys[3])),
            Duration::from_secs(300),
        );
        assert_eq!(cache.len(), 3);
        assert!(cache.contains(&keys[0]));
        assert!(!cache.contains(&keys[1]), "LRU entry evicted");
        assert!(cache.contains(&keys[2]) && cache.contains(&keys[3]));
    }

    #[tokio::test(start_paused = true)]
    async fn lru_ties_break_by_earliest_expiry_then_key() {
        let cache = CimdCache::new(2);
        let (a, b, c) = (key(21), key(22), key(23));
        // Same instant: identical last_accessed.
        cache.insert(&b, Arc::new(doc_for(&b)), Duration::from_secs(100));
        cache.insert(&a, Arc::new(doc_for(&a)), Duration::from_secs(200));
        cache.insert(&c, Arc::new(doc_for(&c)), Duration::from_secs(300));
        assert!(!cache.contains(&b), "earliest expiry evicted on a tie");
        assert!(cache.contains(&a) && cache.contains(&c));

        let cache = CimdCache::new(2);
        cache.insert(&b, Arc::new(doc_for(&b)), Duration::from_secs(100));
        cache.insert(&a, Arc::new(doc_for(&a)), Duration::from_secs(100));
        cache.insert(&c, Arc::new(doc_for(&c)), Duration::from_secs(100));
        assert!(!cache.contains(&a), "smallest key evicted on a full tie");
    }

    #[tokio::test(start_paused = true)]
    async fn the_bound_holds_under_many_inserts() {
        let cache = CimdCache::new(8);
        for i in 0..100 {
            let k = key(100 + i);
            cache.insert(&k, Arc::new(doc_for(&k)), Duration::from_secs(300));
            assert!(cache.len() <= 8);
        }
        assert_eq!(cache.len(), 8);
    }

    #[tokio::test(start_paused = true)]
    async fn successful_fetch_is_stored_with_its_ttl_and_uncacheable_one_is_not() {
        let cache = CimdCache::new(4);
        let k = key(30);
        let doc = cache
            .get_or_fetch(&k, FIVE_MIN, || async {
                Ok(FetchedDocument {
                    document: doc_for(&key(30)),
                    ttl: Some(Duration::from_secs(30)),
                })
            })
            .await
            .expect("fetch succeeds");
        assert_eq!(doc.client_id(), k);
        assert!(cache.get_fresh(&k).is_some());
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(cache.get_fresh(&k).is_none());

        let k = key(31);
        cache
            .get_or_fetch(&k, FIVE_MIN, || async {
                Ok(FetchedDocument {
                    document: doc_for(&key(31)),
                    ttl: None,
                })
            })
            .await
            .expect("fetch succeeds");
        assert!(!cache.contains(&k), "no-store documents are not cached");
    }

    #[tokio::test(start_paused = true)]
    async fn failed_fetches_never_populate_or_clobber_the_cache() {
        let cache = CimdCache::new(4);
        let k = key(40);
        let err = cache
            .get_or_fetch(&k, FIVE_MIN, || async {
                Err(CimdRejection::new(CimdRejectionReason::FetchFailed, "503"))
            })
            .await
            .expect_err("fails");
        assert_eq!(err.reason, CimdRejectionReason::FetchFailed);
        assert!(!cache.contains(&k));

        // An existing (expired) entry is neither evicted nor extended by a
        // failed refresh.
        cache.insert(&k, Arc::new(doc_for(&k)), Duration::from_secs(10));
        tokio::time::advance(Duration::from_secs(11)).await;
        let err = cache
            .get_or_fetch(&k, FIVE_MIN, || async {
                Err(CimdRejection::new(CimdRejectionReason::InvalidJson, "bad"))
            })
            .await
            .expect_err("fails");
        assert_eq!(err.reason, CimdRejectionReason::InvalidJson);
        assert!(cache.contains(&k), "failed refresh does not evict");
        assert!(
            cache.get_fresh(&k).is_none(),
            "failed refresh does not extend"
        );
    }

    #[tokio::test]
    async fn concurrent_cold_requests_for_one_key_issue_one_fetch() {
        let cache = Arc::new(CimdCache::new(4));
        let calls = Arc::new(AtomicUsize::new(0));
        let k = key(50);
        let tasks: Vec<_> = (0..4)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let calls = Arc::clone(&calls);
                let k = k.clone();
                tokio::spawn(async move {
                    cache
                        .get_or_fetch(&k, Duration::from_secs(5), || async {
                            calls.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            Ok(FetchedDocument {
                                document: doc_for(&key(50)),
                                ttl: Some(FIVE_MIN),
                            })
                        })
                        .await
                })
            })
            .collect();
        for task in tasks {
            let doc = task.await.expect("join").expect("all succeed");
            assert_eq!(doc.client_id(), k);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.in_flight_len(), 0);
    }

    #[tokio::test]
    async fn waiters_share_a_failing_leaders_reason_and_the_next_request_refetches() {
        let cache = Arc::new(CimdCache::new(4));
        let calls = Arc::new(AtomicUsize::new(0));
        let k = key(60);
        let tasks: Vec<_> = (0..4)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let calls = Arc::clone(&calls);
                let k = k.clone();
                tokio::spawn(async move {
                    cache
                        .get_or_fetch(&k, Duration::from_secs(5), || async {
                            calls.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            Err(CimdRejection::new(
                                CimdRejectionReason::Oversized,
                                "too big",
                            ))
                        })
                        .await
                })
            })
            .collect();
        for task in tasks {
            let err = task.await.expect("join").expect_err("all fail");
            assert_eq!(err.reason, CimdRejectionReason::Oversized);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let calls_after = Arc::clone(&calls);
        cache
            .get_or_fetch(&k, Duration::from_secs(5), || async move {
                calls_after.fetch_add(1, Ordering::SeqCst);
                Ok(FetchedDocument {
                    document: doc_for(&key(60)),
                    ttl: Some(FIVE_MIN),
                })
            })
            .await
            .expect("a fresh fetch after the failure");
        assert_eq!(calls.load(Ordering::SeqCst), 2, "failures are never cached");
    }

    #[tokio::test]
    async fn a_33rd_distinct_fetch_without_a_permit_times_out() {
        let cache = Arc::new(CimdCache::new(64));
        let release = Arc::new(tokio::sync::Notify::new());
        let started = Arc::new(AtomicUsize::new(0));
        let mut holders = Vec::new();
        for i in 0..MAX_CONCURRENT_CIMD_FETCHES {
            let cache = Arc::clone(&cache);
            let release = Arc::clone(&release);
            let started = Arc::clone(&started);
            holders.push(tokio::spawn(async move {
                let k = key(1000 + i);
                cache
                    .get_or_fetch(&k, Duration::from_secs(30), || async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        release.notified().await;
                        Ok(FetchedDocument {
                            document: doc_for(&key(1000 + i)),
                            ttl: None,
                        })
                    })
                    .await
            }));
        }
        while started.load(Ordering::SeqCst) < MAX_CONCURRENT_CIMD_FETCHES {
            tokio::task::yield_now().await;
        }

        let ran = Arc::new(AtomicUsize::new(0));
        let ran_inner = Arc::clone(&ran);
        let k = key(2000);
        let err = cache
            .get_or_fetch(&k, Duration::from_millis(200), || async move {
                ran_inner.fetch_add(1, Ordering::SeqCst);
                Ok(FetchedDocument {
                    document: doc_for(&key(2000)),
                    ttl: None,
                })
            })
            .await
            .expect_err("no permit inside the budget");
        assert_eq!(err.reason, CimdRejectionReason::Timeout);
        assert_eq!(ran.load(Ordering::SeqCst), 0, "the fetch never started");
        assert_eq!(cache.in_flight_len(), MAX_CONCURRENT_CIMD_FETCHES);

        release.notify_waiters();
        for holder in holders {
            holder.await.expect("join").expect("holders finish");
        }
        assert_eq!(cache.in_flight_len(), 0);
    }

    #[tokio::test]
    async fn a_dropped_leader_leaves_no_in_flight_entry_and_waiters_recover() {
        let cache = Arc::new(CimdCache::new(4));
        let k = key(70);
        let leader = {
            let cache = Arc::clone(&cache);
            let k = k.clone();
            tokio::spawn(async move {
                cache
                    .get_or_fetch(&k, Duration::from_secs(30), || async {
                        std::future::pending::<()>().await;
                        unreachable!("never completes")
                    })
                    .await
            })
        };
        while cache.in_flight_len() == 0 {
            tokio::task::yield_now().await;
        }
        let waiter = {
            let cache = Arc::clone(&cache);
            let k = k.clone();
            tokio::spawn(async move {
                cache
                    .get_or_fetch(&k, Duration::from_secs(5), || async {
                        Ok(FetchedDocument {
                            document: doc_for(&key(70)),
                            ttl: Some(FIVE_MIN),
                        })
                    })
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        leader.abort();
        assert!(leader.await.expect_err("aborted").is_cancelled());

        let doc = waiter
            .await
            .expect("join")
            .expect("the waiter leads a fresh fetch after the leader is dropped");
        assert_eq!(doc.client_id(), k);
        assert_eq!(cache.in_flight_len(), 0);

        // A leader cancelled by its own budget also cleans up.
        let err = cache
            .get_or_fetch(&key(71), Duration::from_millis(50), || async {
                std::future::pending::<()>().await;
                unreachable!("never completes")
            })
            .await
            .expect_err("times out");
        assert_eq!(err.reason, CimdRejectionReason::Timeout);
        assert_eq!(cache.in_flight_len(), 0);
    }
}
