//! A refresh without rotation that is overtaken by the end of its session, run
//! through the real service against any store.
//!
//! With `token.refresh_rotation = false`, a refresh writes nothing to the
//! session store. Signing the access token can take a while, for example with
//! KMS. These tests run another request to its end in the meantime.
//! [`OverlappedKeys`] makes that happen every time.

use std::future::Future;
use std::pin::Pin;

use oidc_exchange_core::config::Config;
use oidc_exchange_core::domain::{
    new_family_id, oauth21_digest, session_id_for_family, AuditEventType, AuditOutcome,
    AuditSeverity, OperatorAuthMechanism, OperatorPrincipal,
};
use oidc_exchange_core::service::refresh::RefreshRequest;
use oidc_exchange_core::service::revoke::RevokeRequest;
use oidc_exchange_core::service::AppService;

use super::*;

pub(crate) type Request = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A key manager that runs the request in `meanwhile` while it signs.
pub(crate) struct OverlappedKeys {
    pub(crate) keys: MockKeyManager,
    pub(crate) meanwhile: Arc<Mutex<Option<Request>>>,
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

/// What overtakes the refresh.
#[derive(Clone, Copy, Debug)]
enum End {
    SignOut,
    SignOutWithAccessToken,
    RevocationById,
    RevocationOfAll,
    Suspension,
    SuspensionAndReactivation,
    /// A suspension has written the status and has not revoked the sessions,
    /// because it failed or is still running. Nobody has repeated it yet, so
    /// the session is still there, and only the user shows the suspension.
    UnfinishedSuspension,
    /// The same, and then the suspension is repeated. That is answered with
    /// success, and revokes the sessions.
    RepeatedSuspension,
    Deletion,
}

impl End {
    const ALL: [Self; 9] = [
        Self::SignOut,
        Self::SignOutWithAccessToken,
        Self::RevocationById,
        Self::RevocationOfAll,
        Self::Suspension,
        Self::SuspensionAndReactivation,
        Self::UnfinishedSuspension,
        Self::RepeatedSuspension,
        Self::Deletion,
    ];
}

/// A session, as its user and their client know it.
#[derive(Clone)]
struct SignedIn {
    user_id: String,
    family_id: String,
    refresh_token: String,
    access_token: String,
}

fn status_patch(status: UserStatus) -> UserPatch {
    UserPatch {
        email: None,
        display_name: None,
        metadata: None,
        claims: None,
        status: Some(status),
    }
}

/// Run `end` against the session, and check that it is answered with success.
/// [`End::UnfinishedSuspension`] is the exception: it is only the status write
/// of a suspension, which nobody has answered.
async fn end_session(service: &AppService, users: &impl UserRepository, at: &SignedIn, end: End) {
    let operator = OperatorPrincipal {
        id: "usr_operator".to_string(),
        mechanism: OperatorAuthMechanism::OperatorToken,
    };
    let set_status = async |status: UserStatus| {
        service
            .admin_update_user(&operator, &at.user_id, &status_patch(status))
            .await
            .expect("set the status");
    };
    let revoke = async |token: &str, hint: &str| {
        let request = RevokeRequest {
            token: token.to_string(),
            token_type_hint: Some(hint.to_string()),
            ..Default::default()
        };
        service.revoke(request).await.expect("sign out");
    };
    match end {
        End::SignOut => revoke(&at.refresh_token, "refresh_token").await,
        End::SignOutWithAccessToken => revoke(&at.access_token, "access_token").await,
        End::RevocationById => service
            .admin_revoke_user_session(
                &operator,
                &at.user_id,
                &session_id_for_family(&at.family_id),
            )
            .await
            .expect("revoke the session"),
        End::RevocationOfAll => {
            let revoked = service
                .admin_revoke_user_sessions(&operator, &at.user_id, None)
                .await;
            assert_eq!(revoked.expect("revoke the sessions"), 1);
        }
        End::Suspension => set_status(UserStatus::Suspended).await,
        End::SuspensionAndReactivation => {
            set_status(UserStatus::Suspended).await;
            set_status(UserStatus::Active).await;
        }
        End::UnfinishedSuspension => {
            users
                .update_user(&at.user_id, &status_patch(UserStatus::Suspended))
                .await
                .expect("write the status");
        }
        End::RepeatedSuspension => {
            users
                .update_user(&at.user_id, &status_patch(UserStatus::Suspended))
                .await
                .expect("write the status");
            set_status(UserStatus::Suspended).await;
        }
        End::Deletion => service
            .admin_delete_user(&operator, &at.user_id)
            .await
            .expect("delete"),
    }
}

/// What the audit log says about how a refresh ended.
type Outcome = (AuditEventType, AuditSeverity, AuditOutcome, Option<String>);

/// The outcomes of the refreshes since the last call.
async fn refresh_outcomes(audit: &MockAuditLog, seen: &mut usize) -> Vec<Outcome> {
    let events = audit.events().await;
    let new = events[*seen..].iter().filter(|event| {
        event.event_type == AuditEventType::TokenRefresh || event.outcome != AuditOutcome::Success
    });
    let outcomes = new
        .map(|event| {
            (
                event.event_type.clone(),
                event.severity,
                event.outcome.clone(),
                event.actor.clone(),
            )
        })
        .collect();
    *seen = events.len();
    outcomes
}

/// A session ends, or its user is suspended or deleted, while the access token
/// of a refresh without rotation is being signed. The refresh returns no token,
/// and its answer and audit event are those of a refresh that arrives
/// afterwards. Every call of `users` returns the same user store.
pub async fn assert_overtaken_refresh_is_refused<U: UserRepository + 'static>(
    users: impl Fn() -> U,
    sessions: impl SessionRepository + 'static,
) {
    let mut config = Config::test_default();
    config.token.refresh_rotation = false;
    config.audit.emit_threshold = AuditSeverity::Debug;
    let audience = config.token.audience.as_str().to_string();

    let (store, audit) = (users(), MockAuditLog::new());
    let meanwhile = Arc::new(Mutex::new(None));
    let mut cases = Vec::new();
    for end in End::ALL {
        let refresh_token = format!("overtaken-by-{end:?}");
        let user = store
            .create_user(&NewUser {
                external_id: refresh_token.clone(),
                provider: "mock".to_string(),
                email: None,
                display_name: None,
            })
            .await
            .expect("create the user");
        let family_id = new_family_id();
        let now = Timestamp::now();
        sessions
            .store_refresh_token(&Session {
                user_id: user.id.clone(),
                refresh_token_hash: oauth21_digest(&refresh_token),
                family_id: family_id.clone(),
                generation: 0,
                provider: "mock".to_string(),
                expires_at: now + SignedDuration::from_hours(1),
                rotated_at: None,
                device_id: None,
                user_agent: None,
                ip_address: None,
                location: None,
                session_kind: SessionKind::FirstParty,
                audience: audience.clone(),
                client_id: None,
                client_name: None,
                scopes: Vec::new(),
                created_at: now,
            })
            .await
            .expect("store the session");
        let signed_in = SignedIn {
            user_id: user.id,
            family_id,
            refresh_token,
            access_token: String::new(),
        };
        cases.push((end, signed_in));
    }

    let service = Arc::new(AppService::new(
        Box::new(store),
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
    ));
    let refresh = async |at: &SignedIn| {
        let request = RefreshRequest {
            refresh_token: at.refresh_token.clone(),
            ..Default::default()
        };
        service.refresh(request).await
    };

    let mut seen = 0;
    for (end, mut at) in cases {
        at.access_token = refresh(&at).await.expect("refresh").access_token;
        let outcomes = refresh_outcomes(&audit, &mut seen).await;
        assert_eq!(outcomes.len(), 1, "{end:?}: {outcomes:?}");
        assert_eq!(outcomes[0].0, AuditEventType::TokenRefresh, "{end:?}");

        let ending = {
            let (service, users, at) = (service.clone(), users(), at.clone());
            async move { end_session(&service, &users, &at, end).await }
        };
        *meanwhile.lock().await = Some(Box::pin(ending) as Request);
        let overtaken = refresh(&at).await;
        assert!(meanwhile.lock().await.is_none(), "{end:?}: not overtaken");
        let Err(overtaken) = overtaken else {
            panic!("{end:?}: the refresh returned an access token");
        };
        let overtaken_outcomes = refresh_outcomes(&audit, &mut seen).await;
        assert_eq!(overtaken_outcomes.len(), 1, "{overtaken_outcomes:?}");

        let late = refresh(&at).await.expect_err("refused");
        assert_eq!(overtaken.to_string(), late.to_string(), "{end:?}");
        let late_outcomes = refresh_outcomes(&audit, &mut seen).await;
        assert_eq!(overtaken_outcomes, late_outcomes, "{end:?}");
        match end {
            // The session is still there, so only the second look at the user
            // refuses this refresh.
            End::UnfinishedSuspension => {
                assert!(matches!(late, Error::UserSuspended { .. }), "{late:?}");
            }
            _ => assert!(
                matches!(late, Error::InvalidToken { .. }),
                "{end:?}: {late:?}"
            ),
        }
    }
}
