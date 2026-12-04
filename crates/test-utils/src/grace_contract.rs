//! A refresh token that a client sends again after it was replaced, run through
//! the real service against any store.

use std::future::Future;
use std::pin::Pin;

use oidc_exchange_core::config::Config;
use oidc_exchange_core::domain::{
    new_family_id, AuditEventType, AuditOutcome, AuditSeverity, TokenResponse,
};
use oidc_exchange_core::service::refresh::RefreshRequest;
use oidc_exchange_core::service::revoke::RevokeRequest;
use oidc_exchange_core::service::AppService;

use super::*;

type Request = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A key manager that runs the request in `meanwhile` while it signs. A refresh
/// signs after it has found the session and before it replaces its token.
struct OverlappedKeys {
    keys: MockKeyManager,
    meanwhile: Arc<Mutex<Option<Request>>>,
}

#[async_trait]
impl KeyManager for OverlappedKeys {
    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let meanwhile = self.meanwhile.lock().await.take();
        if let Some(request) = meanwhile {
            request.await;
        }
        self.keys.sign(payload).await
    }

    async fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool> {
        self.keys.verify(payload, signature).await
    }

    async fn public_jwk(&self) -> Result<serde_json::Value> {
        self.keys.public_jwk().await
    }

    fn algorithm(&self) -> &str {
        self.keys.algorithm()
    }

    fn key_id(&self) -> &str {
        self.keys.key_id()
    }
}

/// What the audit log says about a request. The flag is the `grace` of a
/// refresh that succeeded.
type Recorded = (AuditEventType, AuditSeverity, AuditOutcome, Option<bool>);

const REUSE: Recorded = (
    AuditEventType::RefreshTokenReuse,
    AuditSeverity::Warning,
    AuditOutcome::Success,
    None,
);

fn refreshed(grace: bool) -> Recorded {
    (
        AuditEventType::TokenRefresh,
        AuditSeverity::Info,
        AuditOutcome::Success,
        Some(grace),
    )
}

/// A refusal that says nothing about theft.
fn assert_refused(answer: &Result<TokenResponse>, recorded: &[Recorded], case: &str) {
    assert!(
        matches!(answer, Err(Error::InvalidToken { .. })),
        "{case}: {answer:?}"
    );
    assert_eq!(recorded.len(), 1, "{case}: {recorded:?}");
    let (event_type, severity, _, _) = &recorded[0];
    assert_eq!(
        (event_type, severity),
        (&AuditEventType::ValidationFailed, &AuditSeverity::Debug),
        "{case}"
    );
}

#[derive(Clone)]
struct Fixture {
    service: Arc<AppService>,
    audit: MockAuditLog,
    meanwhile: Arc<Mutex<Option<Request>>>,
}

impl Fixture {
    /// The service with the given grace period, and one session for each of
    /// `tokens`, all of the same user.
    async fn new(
        users: impl UserRepository + 'static,
        sessions: impl SessionRepository + 'static,
        grace_secs: u64,
        tokens: &[&str],
    ) -> Self {
        let mut config = Config::test_default();
        config.token.refresh_rotation_grace = std::time::Duration::from_secs(grace_secs);
        config.audit.emit_threshold = AuditSeverity::Debug;

        let user = users
            .create_user(&NewUser {
                external_id: "sends-tokens-again".to_string(),
                provider: "mock".to_string(),
                email: None,
                display_name: None,
            })
            .await
            .expect("create the user");
        let now = Timestamp::now();
        for token in tokens {
            sessions
                .store_refresh_token(&Session {
                    user_id: user.id.clone(),
                    refresh_token_hash: Secret::new(session_contract::fixture_hash(token)),
                    family_id: new_family_id(),
                    generation: 0,
                    provider: "mock".to_string(),
                    expires_at: now + SignedDuration::from_hours(1),
                    rotated_at: None,
                    device_id: None,
                    user_agent: None,
                    ip_address: None,
                    location: None,
                    session_kind: SessionKind::FirstParty,
                    audience: config.token.audience.as_str().to_string(),
                    client_id: None,
                    client_name: None,
                    scopes: Vec::new(),
                    created_at: now,
                })
                .await
                .expect("store a session");
        }

        let audit = MockAuditLog::new();
        let meanwhile = Arc::new(Mutex::new(None));
        let service = AppService::new(
            Box::new(users),
            Box::new(sessions),
            Box::new(OverlappedKeys {
                keys: MockKeyManager::new(),
                meanwhile: meanwhile.clone(),
            }),
            Box::new(audit.clone()),
            Box::new(MockUserSync::new()),
            Box::new(MockRateLimiter::new()),
            HashMap::new(),
            Box::new(MockClientResolver::new()),
            config,
        );
        Self {
            service: Arc::new(service),
            audit,
            meanwhile,
        }
    }

    /// Send `token` to `/token`, and return the answer and what is recorded
    /// meanwhile.
    async fn send(&self, token: &str) -> (Result<TokenResponse>, Vec<Recorded>) {
        let before = self.audit.events().await.len();
        let answer = self
            .service
            .refresh(RefreshRequest {
                refresh_token: token.to_string(),
                ..Default::default()
            })
            .await;
        let events = self.audit.events().await.split_off(before);
        let recorded = events
            .into_iter()
            .map(|e| {
                let grace = e.detail.get("grace").and_then(|grace| grace.as_bool());
                (e.event_type, e.severity, e.outcome, grace)
            })
            .collect();
        (answer, recorded)
    }

    /// Send `token`, which works, and return the one that replaces it. `grace`
    /// says whether `token` had been replaced before.
    async fn refresh(&self, token: &str, grace: bool, case: &str) -> String {
        let (answer, recorded) = self.send(token).await;
        let answer = answer.unwrap_or_else(|e| panic!("{case}: {e:?}"));
        assert_eq!(recorded, [refreshed(grace)], "{case}");
        answer.refresh_token.expect("a new token").into_inner()
    }

    async fn sign_out(&self, token: &str) {
        let request = RevokeRequest {
            token: token.to_string(),
            ..Default::default()
        };
        self.service.revoke(request).await.expect("sign out");
    }
}

/// A client sends a token again and again in its grace period, because it does
/// not get the answers or because several tabs refresh at once. Each copy gets
/// a new token, the newest of them is the live one, and no copy is taken for
/// theft: not when another request overtakes it, and not when the session has
/// ended.
pub async fn assert_a_replaced_token_works_in_its_grace_period(
    users: impl UserRepository + 'static,
    sessions: impl SessionRepository + 'static,
) {
    // As long as the configuration allows, so that a slow store does not matter.
    let tokens = ["sent-again", "overtaken", "signed-out"];
    let f = Fixture::new(users, sessions, 60, &tokens).await;

    let first = tokens[0];
    let mut answers = vec![f.refresh(first, false, "first copy").await];
    for copy in 2..=5 {
        answers.push(f.refresh(first, true, &format!("copy {copy}")).await);
    }
    // The token from the first answer was replaced too. It still works, and so
    // does the first one after that.
    let older = answers[0].clone();
    answers.push(f.refresh(&older, true, "an older answer").await);
    answers.push(f.refresh(first, true, "the first token again").await);
    let newest = answers.last().expect("has answers");
    f.refresh(newest, false, "the newest answer").await;

    // A copy finds the session, and another one is faster. It is refused like
    // any other request that loses this race, and the session goes on.
    let first = tokens[1];
    f.refresh(first, false, "first copy").await;
    f.refresh(first, true, "second copy").await;
    let winner = Arc::new(Mutex::new(None));
    let faster = {
        let (f, winner) = (f.clone(), winner.clone());
        async move {
            let token = f.refresh(first, true, "the faster copy").await;
            *winner.lock().await = Some(token);
        }
    };
    *f.meanwhile.lock().await = Some(Box::pin(faster));
    let (answer, mut recorded) = f.send(first).await;
    let winner = winner.lock().await.take().expect("the faster copy ran");
    assert_eq!(recorded.remove(0), refreshed(true));
    assert_refused(&answer, &recorded, "the slower copy");
    let newest = f.refresh(&winner, false, "the faster copy's answer").await;
    f.refresh(first, true, "the slower copy again").await;

    // The user signs out after a copy has found the session.
    let sign_out = {
        let f = f.clone();
        async move { f.sign_out(&newest).await }
    };
    *f.meanwhile.lock().await = Some(Box::pin(sign_out));
    let (answer, mut recorded) = f.send(first).await;
    assert_eq!(recorded.remove(0).0, AuditEventType::TokenRevocation);
    assert_refused(&answer, &recorded, "overtaken by the sign-out");

    // The user signs out, and the copies come after that.
    let first = tokens[2];
    let second = f.refresh(first, false, "first copy").await;
    let third = f.refresh(first, true, "second copy").await;
    f.sign_out(&third).await;
    for (token, case) in [
        (first, "replaced twice"),
        (second.as_str(), "replaced once"),
        (first, "again"),
    ] {
        let (answer, recorded) = f.send(token).await;
        assert_refused(&answer, &recorded, case);
    }
}

/// Once its grace period is over, a replaced token is taken for a stolen one,
/// whether it was replaced once or twice: the session ends, and the alarm is
/// recorded.
pub async fn assert_a_replaced_token_is_reuse_after_its_grace_period(
    users: impl UserRepository + 'static,
    sessions: impl SessionRepository + 'static,
) {
    let tokens = ["replaced-once", "replaced-twice", "other"];
    let f = Fixture::new(users, sessions, 1, &tokens).await;
    let mut live = Vec::new();
    for (token, refreshes) in tokens.iter().zip([1, 2, 1]) {
        let mut newest = token.to_string();
        for _ in 0..refreshes {
            newest = f.refresh(&newest, false, token).await;
        }
        live.push(newest);
    }
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    for (token, newest) in tokens.iter().zip(&live).take(2) {
        let (answer, recorded) = f.send(token).await;
        assert!(
            matches!(answer, Err(Error::InvalidToken { .. })),
            "{token}: {answer:?}"
        );
        assert_eq!(recorded, [REUSE], "{token}");
        let (answer, recorded) = f.send(newest).await;
        assert_refused(&answer, &recorded, token);
    }
    f.refresh(&live[2], false, "another session").await;
}
