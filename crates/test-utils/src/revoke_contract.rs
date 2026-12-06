//! Signing out (`POST /revoke` with a refresh token) while the session is being
//! refreshed, run through the real service against any store.
//!
//! The service looks the token up and then deletes the session it found.
//! [`Overlap`] runs refreshes to their end between the two, every time.

use std::collections::VecDeque;

use oidc_exchange_core::config::Config;
use oidc_exchange_core::domain::{AuditEventType, AuditOutcome, ClientAddr, TokenResponse};
use oidc_exchange_core::service::exchange::{ExchangeCredential, ExchangeRequest};
use oidc_exchange_core::service::refresh::RefreshRequest;
use oidc_exchange_core::service::revoke::RevokeRequest;
use oidc_exchange_core::service::AppService;

use super::*;

const PROVIDER: &str = "mock";

/// How many times `/revoke` tries to delete a session that keeps being
/// refreshed.
const ATTEMPTS: usize = 5;

/// A session store that runs the refreshes in `meanwhile` inside
/// `revoke_session`, before anything is deleted.
struct Overlap<S> {
    sessions: Arc<S>,
    meanwhile: Arc<Mutex<Meanwhile>>,
}

/// The app's other tab: it refreshes `refreshes[n]` times during the `n`th
/// deletion, always with the newest token it has.
#[derive(Default)]
struct Meanwhile {
    tab: Option<Tab>,
    refreshes: VecDeque<usize>,
    /// The store cannot list sessions during the sign-out.
    listing_fails: bool,
}

impl<S: SessionRepository> Overlap<S> {
    async fn run_meanwhile(&self) {
        let (tab, refreshes) = {
            let mut meanwhile = self.meanwhile.lock().await;
            let refreshes = meanwhile.refreshes.pop_front().unwrap_or(0);
            (meanwhile.tab.take(), refreshes)
        };
        if let Some(mut tab) = tab {
            for _ in 0..refreshes {
                tab.refresh().await;
            }
            self.meanwhile.lock().await.tab = Some(tab);
        }
    }
}

/// One signed-in copy of the app and every refresh token that it has had.
struct Tab {
    service: Arc<AppService>,
    tokens: Vec<String>,
}

impl Tab {
    async fn refresh(&mut self) {
        let newest = self.tokens.last().expect("signed in");
        let response = present(&self.service, newest).await.expect("refresh");
        let next = response.refresh_token.expect("refreshes rotate");
        self.tokens.push(next.into_inner());
    }
}

async fn present(service: &AppService, token: &str) -> Result<TokenResponse> {
    service
        .refresh(RefreshRequest {
            refresh_token: token.to_string(),
            ..Default::default()
        })
        .await
}

struct Fixture<S> {
    service: Arc<AppService>,
    sessions: Arc<S>,
    audit: MockAuditLog,
    meanwhile: Arc<Mutex<Meanwhile>>,
}

impl<S: SessionRepository + 'static> Fixture<S> {
    fn new(users: impl UserRepository + 'static, sessions: S) -> Self {
        let sessions = Arc::new(sessions);
        let meanwhile = Arc::new(Mutex::new(Meanwhile::default()));
        let audit = MockAuditLog::new();
        let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
        providers.insert(
            PROVIDER.to_string(),
            Box::new(MockIdentityProvider::new(PROVIDER)),
        );
        let service = AppService::new(
            Box::new(users),
            Box::new(Overlap {
                sessions: sessions.clone(),
                meanwhile: meanwhile.clone(),
            }),
            Box::new(MockKeyManager::new()),
            Box::new(audit.clone()),
            Box::new(MockUserSync::new()),
            Box::new(MockRateLimiter::new()),
            providers,
            Box::new(MockClientResolver::new()),
            Config::test_default(),
        );
        Self {
            service: Arc::new(service),
            sessions,
            audit,
            meanwhile,
        }
    }

    async fn sign_in(&self) -> Tab {
        let request = ExchangeRequest {
            provider_access_token: None,
            credential: ExchangeCredential::AuthorizationCode {
                code: "code".to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
            },
            provider: PROVIDER.to_string(),
            client_addr: ClientAddr::Unknown,
            user_agent: None,
            device_id: None,
            location: None,
        };
        let response = self.service.exchange(request).await.expect("sign in");
        self.tab(response.refresh_token.expect("token").into_inner())
    }

    fn tab(&self, token: String) -> Tab {
        Tab {
            service: self.service.clone(),
            tokens: vec![token],
        }
    }

    /// Sign out with `tab`'s first token while `tab` refreshes: `earlier` times
    /// just before the request, and `during[n]` times between the service's
    /// `n`th look at the session and its attempt to delete it. Returns the
    /// answer and what it added to the audit log.
    async fn sign_out(
        &self,
        mut tab: Tab,
        earlier: usize,
        during: &[usize],
    ) -> (Result<()>, Tab, Vec<AuditEvent>) {
        let presented = tab.tokens[0].clone();
        for _ in 0..earlier {
            tab.refresh().await;
        }
        let listing_fails = self.meanwhile.lock().await.listing_fails;
        *self.meanwhile.lock().await = Meanwhile {
            tab: Some(tab),
            refreshes: during.iter().copied().collect(),
            listing_fails,
        };
        let before = self.audit.events().await.len();
        let answer = self
            .service
            .revoke(RevokeRequest {
                token: presented,
                token_type_hint: Some("refresh_token".to_string()),
                ..Default::default()
            })
            .await;
        let events = self.audit.events().await.split_off(before);
        let mut meanwhile = std::mem::take(&mut *self.meanwhile.lock().await);
        assert!(
            meanwhile.refreshes.iter().all(|refreshes| *refreshes == 0),
            "a planned refresh did not run"
        );
        let refreshes = |event: &AuditEvent| event.event_type == AuditEventType::TokenRefresh;
        assert_eq!(
            events.iter().filter(|event| refreshes(event)).count(),
            during.iter().sum::<usize>()
        );
        (
            answer,
            meanwhile.tab.take().expect("the tab is still there"),
            events.into_iter().filter(|e| !refreshes(e)).collect(),
        )
    }

    /// The session of `tab` has ended: `/token` refuses every token it has had.
    async fn assert_ended(&self, tab: &Tab, case: &str) {
        let hash = |token: &str| Secret::new(session_contract::fixture_hash(token));
        for token in tab.tokens.iter().rev() {
            let live = self
                .sessions
                .get_session_by_refresh_token(&hash(token))
                .await
                .expect("look up");
            assert!(live.is_none(), "{case}: {live:?} is still live");
        }
        for token in tab.tokens.iter().rev() {
            let refused = present(&self.service, token).await;
            assert!(
                matches!(refused, Err(Error::InvalidToken { .. })),
                "{case}: {refused:?}"
            );
        }
    }
}

/// The one event of a sign-out that ended a session.
fn assert_success_event(events: &[AuditEvent], case: &str) {
    let recorded: Vec<_> = events
        .iter()
        .map(|e| (&e.event_type, &e.outcome, e.actor.is_some()))
        .collect();
    assert_eq!(
        recorded,
        [(
            &AuditEventType::TokenRevocation,
            &AuditOutcome::Success,
            true
        )],
        "{case}"
    );
}

/// A user signs out while the app refreshes the session elsewhere. The session
/// ends whichever token it has by then, and nothing else does. If it is
/// refreshed again before every attempt to delete it, the caller gets an error
/// and can repeat the request.
pub async fn assert_sign_out_ends_a_session_that_is_being_refreshed(
    users: impl UserRepository + 'static,
    sessions: impl SessionRepository + 'static,
) {
    let f = Fixture::new(users, sessions);
    let mut other = f.sign_in().await;

    for (earlier, during) in [
        (0, &[][..]),
        (0, &[1]),
        (0, &[2]),
        (0, &[1, 2, 1, 1]),
        (1, &[]),
        (2, &[]),
        (1, &[1]),
        (3, &[2, 1]),
    ] {
        let case = format!("{earlier} refreshes before the lookup, then {during:?}");
        let tab = f.sign_in().await;
        let (answer, tab, events) = f.sign_out(tab, earlier, during).await;
        answer.unwrap_or_else(|e| panic!("{case}: {e:?}"));
        f.assert_ended(&tab, &case).await;
        assert_success_event(&events, &case);
    }

    let tab = f.sign_in().await;
    let (answer, tab, events) = f.sign_out(tab, 0, &[1; ATTEMPTS]).await;
    assert!(
        matches!(answer, Err(Error::StoreError { .. })),
        "{answer:?}"
    );
    assert!(events.is_empty(), "{events:?}");
    let (answer, tab, events) = f.sign_out(tab, 0, &[]).await;
    answer.expect("repeat");
    f.assert_ended(&tab, "repeated").await;
    assert_success_event(&events, "repeated");

    // The session was refreshed, and the store fails when the service looks for
    // it again. That is an error too, and never a `200`.
    let tab = f.sign_in().await;
    f.meanwhile.lock().await.listing_fails = true;
    let (answer, tab, events) = f.sign_out(tab, 0, &[1]).await;
    assert!(
        matches!(answer, Err(Error::StoreError { .. })),
        "{answer:?}"
    );
    assert!(events.is_empty(), "{events:?}");
    let (answer, tab, events) = f.sign_out(tab, 0, &[]).await;
    answer.expect("repeat");
    f.assert_ended(&tab, "after a failed listing").await;
    assert_success_event(&events, "after a failed listing");

    other.refresh().await;
}

/// The refresh tokens for [`assert_sign_out_ends_a_session_from_before_rotation`].
/// The caller stores a session for each of them, under
/// `session_contract::fixture_hash(token)` and without a family.
pub const PRE_ROTATION_TOKENS: [&str; 3] = ["pre-rotation-0", "pre-rotation-1", "pre-rotation-2"];

/// Create the user for [`PRE_ROTATION_TOKENS`] and return their id.
pub async fn create_user(users: &impl UserRepository) -> String {
    let user = NewUser {
        external_id: "signed in long ago".to_string(),
        provider: PROVIDER.to_string(),
        email: None,
        display_name: None,
    };
    users.create_user(&user).await.expect("create user").id
}

/// Store the sessions for [`PRE_ROTATION_TOKENS`] in a store whose
/// `store_refresh_token` accepts a session without a family.
pub async fn store_pre_rotation_sessions(sessions: &impl SessionRepository, user_id: &str) {
    let now = Timestamp::now();
    // The first is the oldest, so that it is not simply the first in a listing.
    for (n, token) in (0..).zip(PRE_ROTATION_TOKENS.into_iter().rev()) {
        let mut session = session_contract::generation_session(
            user_id,
            &session_contract::fixture_family_id(token),
            0,
            session_contract::fixture_hash(token),
            now + SignedDuration::from_hours(24),
            now - SignedDuration::from_secs(n),
            None,
        );
        session.family_id = String::new();
        sessions.store_refresh_token(&session).await.expect("store");
    }
}

/// A user signs out of a session from before refresh tokens were rotated, while
/// it is refreshed for the first time. That leaves no record of the old token,
/// and gives the session a family.
pub async fn assert_sign_out_ends_a_session_from_before_rotation(
    users: impl UserRepository + 'static,
    sessions: impl SessionRepository + 'static,
) {
    let f = Fixture::new(users, sessions);
    for (refreshes, token) in PRE_ROTATION_TOKENS.into_iter().enumerate() {
        let case = format!("{refreshes} refreshes");
        let tab = f.tab(token.to_string());
        let (answer, tab, events) = f.sign_out(tab, 0, &[refreshes]).await;
        answer.unwrap_or_else(|e| panic!("{case}: {e:?}"));
        f.assert_ended(&tab, &case).await;
        assert_success_event(&events, &case);
        for later in &PRE_ROTATION_TOKENS[refreshes + 1..] {
            let hash = Secret::new(session_contract::fixture_hash(later));
            let live = f.sessions.get_session_by_refresh_token(&hash).await;
            assert!(live.expect("look up").is_some(), "{case}: {later} ended");
        }
    }
}

#[async_trait]
impl<S: SessionRepository> SessionRepository for Overlap<S> {
    async fn revoke_session(&self, token_hash: &Secret<String>) -> Result<bool> {
        self.run_meanwhile().await;
        self.sessions.revoke_session(token_hash).await
    }

    /// `/token` may call this, but not a sign-out.
    async fn revoke_family(&self, user_id: &str, family_id: &str) -> Result<u64> {
        assert!(
            self.meanwhile.lock().await.tab.is_none(),
            "a sign-out keeps the retirement records that this deletes"
        );
        self.sessions.revoke_family(user_id, family_id).await
    }

    // Everything else goes straight to the store.

    async fn store_refresh_token(&self, session: &Session) -> Result<()> {
        self.sessions.store_refresh_token(session).await
    }
    async fn get_session_by_refresh_token(
        &self,
        token_hash: &Secret<String>,
    ) -> Result<Option<Session>> {
        self.sessions.get_session_by_refresh_token(token_hash).await
    }
    async fn resolve_refresh_token(&self, token_hash: &str) -> Result<RefreshResolution> {
        self.sessions.resolve_refresh_token(token_hash).await
    }
    async fn rotate_refresh_token(&self, live_hash: &str, replacement: &Session) -> Result<bool> {
        self.sessions
            .rotate_refresh_token(live_hash, replacement)
            .await
    }
    async fn revoke_all_user_sessions(&self, user_id: &str) -> Result<u64> {
        self.sessions.revoke_all_user_sessions(user_id).await
    }
    async fn revoke_user_sessions_by_kind(
        &self,
        user_id: &str,
        session_kind: SessionKind,
    ) -> Result<u64> {
        self.sessions
            .revoke_user_sessions_by_kind(user_id, session_kind)
            .await
    }
    async fn update_session_scopes(
        &self,
        token_hash: &Secret<String>,
        family_id: &str,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool> {
        self.sessions
            .update_session_scopes(token_hash, family_id, expected_scopes, new_scopes)
            .await
    }
    async fn list_live_sessions(
        &self,
        user_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<Session>> {
        if self.meanwhile.lock().await.listing_fails {
            return Err(Error::StoreError {
                detail: "the listing fails".to_string(),
            });
        }
        self.sessions.list_live_sessions(user_id, now, limit).await
    }
    async fn count_active_sessions(&self) -> Result<u64> {
        self.sessions.count_active_sessions().await
    }
    async fn cleanup_expired_sessions(&self) -> Result<u64> {
        self.sessions.cleanup_expired_sessions().await
    }
    async fn put_single_use(&self, key: &str, expires_at: Timestamp) -> Result<bool> {
        self.sessions.put_single_use(key, expires_at).await
    }
    async fn take_single_use(&self, key: &str) -> Result<bool> {
        self.sessions.take_single_use(key).await
    }
    async fn single_use_exists(&self, key: &str) -> Result<bool> {
        self.sessions.single_use_exists(key).await
    }
    async fn put_auth_transaction(&self, tx: &AuthTransaction) -> Result<()> {
        self.sessions.put_auth_transaction(tx).await
    }
    async fn claim_auth_transaction_for_callback(
        &self,
        tx_id: &str,
        upstream_state_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>> {
        self.sessions
            .claim_auth_transaction_for_callback(tx_id, upstream_state_hash, now)
            .await
    }
    async fn set_auth_transaction_awaiting_consent(
        &self,
        tx_id: &str,
        user_id: &str,
        email: Option<&str>,
        display_name: Option<&str>,
        nonce_hash: &Secret<String>,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<bool> {
        self.sessions
            .set_auth_transaction_awaiting_consent(
                tx_id,
                user_id,
                email,
                display_name,
                nonce_hash,
                expires_at,
                now,
            )
            .await
    }
    async fn get_auth_transaction(
        &self,
        tx_id: &str,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>> {
        self.sessions.get_auth_transaction(tx_id, now).await
    }
    async fn approve_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        code: &AuthorizationCode,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        self.sessions
            .approve_auth_transaction(tx_id, nonce_hash, code, now)
            .await
    }
    async fn deny_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        self.sessions
            .deny_auth_transaction(tx_id, nonce_hash, now)
            .await
    }
    async fn delete_auth_transaction(&self, tx_id: &str) -> Result<()> {
        self.sessions.delete_auth_transaction(tx_id).await
    }
    async fn consume_authorization_code(
        &self,
        code_hash: &Secret<String>,
        now: Timestamp,
        retain_until: Timestamp,
    ) -> Result<AuthCodeConsumeResult> {
        self.sessions
            .consume_authorization_code(code_hash, now, retain_until)
            .await
    }
    async fn list_authorization_codes(
        &self,
        user_id: &str,
        since: Timestamp,
    ) -> Result<Vec<AuthorizationCode>> {
        self.sessions.list_authorization_codes(user_id, since).await
    }
    async fn cancel_authorization_code(&self, code_hash: &Secret<String>) -> Result<bool> {
        self.sessions.cancel_authorization_code(code_hash).await
    }
    async fn update_authorization_code_scopes(
        &self,
        code_hash: &Secret<String>,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool> {
        self.sessions
            .update_authorization_code_scopes(code_hash, expected_scopes, new_scopes)
            .await
    }
}
