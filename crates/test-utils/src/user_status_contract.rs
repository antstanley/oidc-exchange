//! A status change that overlaps another one or a sign-in of the same user, run
//! through the real service against any store.
//!
//! A status change reads the user, and then the store reads them again and
//! writes the new status. A sign-in finds or registers the user, and then
//! stores a session. These tests run another request to its end in between.
//! [`Overlap`] makes that happen every time.

use std::future::Future;
use std::pin::Pin;

use oidc_exchange_core::config::Config;
use oidc_exchange_core::domain::{
    ClientAddr, OperatorAuthMechanism, OperatorPrincipal, TokenResponse,
};
use oidc_exchange_core::service::exchange::{ExchangeCredential, ExchangeRequest};
use oidc_exchange_core::service::refresh::RefreshRequest;
use oidc_exchange_core::service::AppService;

use super::*;
use crate::oauth21_contract::{
    fixture_code, fixture_nonce_hash, oauth21_base_instant, seed_awaiting_consent,
};

/// The identity provider that the users of these tests sign in with.
pub const PROVIDER: &str = "mock";

/// How often two requests meet inside the store.
const ROUNDS: u64 = 10;

type Request = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A user store that runs the request in `meanwhile` inside the next call that
/// finds or creates a user, after it has done so and before it returns them.
struct Overlap<U> {
    users: Arc<U>,
    meanwhile: Arc<Mutex<Option<Request>>>,
}

impl<U> Overlap<U> {
    async fn run_meanwhile(&self) {
        let meanwhile = self.meanwhile.lock().await.take();
        if let Some(request) = meanwhile {
            request.await;
        }
    }
}

#[async_trait]
impl<U: UserRepository> UserRepository for Overlap<U> {
    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>> {
        let user = self.users.get_user_by_id(user_id).await?;
        self.run_meanwhile().await;
        Ok(user)
    }

    async fn get_user_by_external_id(
        &self,
        external_id: &str,
        provider: &str,
    ) -> Result<Option<User>> {
        let user = self
            .users
            .get_user_by_external_id(external_id, provider)
            .await?;
        if user.is_some() {
            self.run_meanwhile().await;
        }
        Ok(user)
    }

    async fn create_user(&self, user: &NewUser) -> Result<User> {
        let user = self.users.create_user(user).await?;
        self.run_meanwhile().await;
        Ok(user)
    }

    async fn update_user(&self, user_id: &str, patch: &UserPatch) -> Result<User> {
        self.users.update_user(user_id, patch).await
    }

    async fn delete_user(&self, user_id: &str) -> Result<()> {
        self.users.delete_user(user_id).await
    }

    async fn count_by_status(&self) -> Result<HashMap<String, u64>> {
        self.users.count_by_status().await
    }

    async fn list_users(&self, cursor: Option<&str>, limit: u32) -> Result<UserPage> {
        self.users.list_users(cursor, limit).await
    }
}

struct Fixture<U> {
    service: Arc<AppService>,
    provider: MockIdentityProvider,
    users: Arc<U>,
    meanwhile: Arc<Mutex<Option<Request>>>,
}

impl<U: UserRepository + 'static> Fixture<U> {
    fn new(users: U, sessions: impl SessionRepository + 'static) -> Self {
        Self::with_config(users, sessions, Config::test_default())
    }

    fn with_config(users: U, sessions: impl SessionRepository + 'static, config: Config) -> Self {
        let provider = MockIdentityProvider::new(PROVIDER);
        let users = Arc::new(users);
        let meanwhile = Arc::new(Mutex::new(None));
        let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
        providers.insert(PROVIDER.to_string(), Box::new(provider.clone()));
        let service = AppService::new(
            Box::new(Overlap {
                users: users.clone(),
                meanwhile: meanwhile.clone(),
            }),
            Box::new(sessions),
            Box::new(MockKeyManager::new()),
            Box::new(MockAuditLog::new()),
            Box::new(MockUserSync::new()),
            Box::new(MockRateLimiter::new()),
            providers,
            Box::new(MockClientResolver::new()),
            config,
        );
        Self {
            service: Arc::new(service),
            provider,
            users,
            meanwhile,
        }
    }

    /// Sign `subject` in, which registers them if they are new, and return the
    /// user's id.
    async fn sign_in(&self, subject: &str) -> String {
        sign_in(&self.service, &self.provider, subject)
            .await
            .expect("sign in");
        self.user_of(subject).await.expect("signed in").id
    }

    async fn user_of(&self, subject: &str) -> Option<User> {
        self.users
            .get_user_by_external_id(subject, PROVIDER)
            .await
            .expect("get_user_by_external_id")
    }

    async fn status_of(&self, user_id: &str) -> UserStatus {
        let user = self.users.get_user_by_id(user_id).await;
        user.expect("get_user_by_id").expect("user exists").status
    }

    /// Set the status while `meanwhile` runs between the service's read and
    /// the store's.
    async fn set_status_during(
        &self,
        user_id: &str,
        status: UserStatus,
        meanwhile: impl Future<Output = ()> + Send + 'static,
    ) -> Result<User> {
        *self.meanwhile.lock().await = Some(Box::pin(meanwhile));
        let result = set_status(&self.service, user_id, status).await;
        assert!(self.meanwhile.lock().await.is_none(), "nothing overlapped");
        result
    }
}

fn operator() -> OperatorPrincipal {
    OperatorPrincipal {
        id: "usr_operator".to_string(),
        mechanism: OperatorAuthMechanism::OperatorToken,
    }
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

async fn set_status(service: &AppService, user_id: &str, status: UserStatus) -> Result<User> {
    service
        .admin_update_user(&operator(), user_id, &status_patch(status))
        .await
}

async fn sign_in(
    service: &AppService,
    provider: &MockIdentityProvider,
    subject: &str,
) -> Result<TokenResponse> {
    let mut claims = MockIdentityProvider::default_claims();
    claims.subject = subject.to_string();
    provider.set_claims(claims).await;
    service
        .exchange(ExchangeRequest {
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
        })
        .await
}

/// A user is deleted, and may have signed up again, while an earlier
/// suspension or reactivation is still running. They stay deleted, and that
/// request is refused as if it had arrived after the deletion.
pub async fn assert_overlapped_deletion_is_final(
    users: impl UserRepository + 'static,
    sessions: impl SessionRepository + 'static,
) {
    let f = Fixture::new(users, sessions);
    for (before, to) in [
        (UserStatus::Active, UserStatus::Suspended),
        (UserStatus::Suspended, UserStatus::Active),
    ] {
        for signs_up_again in [false, true] {
            let case = format!("{before:?} to {to:?}, signs up again: {signs_up_again}");
            let subject = format!("deleted-{before:?}-{signs_up_again}");
            let user_id = f.sign_in(&subject).await;
            set_status(&f.service, &user_id, before.clone())
                .await
                .expect("set up the status");

            let deletion = {
                let (service, provider) = (f.service.clone(), f.provider.clone());
                let (user_id, subject) = (user_id.clone(), subject.clone());
                async move {
                    service
                        .admin_delete_user(&operator(), &user_id)
                        .await
                        .expect("delete");
                    if signs_up_again {
                        sign_in(&service, &provider, &subject)
                            .await
                            .expect("sign up again");
                    }
                }
            };
            let overlapped = f.set_status_during(&user_id, to.clone(), deletion).await;
            assert_eq!(f.status_of(&user_id).await, UserStatus::Deleted, "{case}");
            let late = set_status(&f.service, &user_id, to.clone()).await;
            assert!(
                matches!(overlapped, Err(Error::InvalidRequest { .. })),
                "{case}: {overlapped:?}"
            );
            assert_eq!(
                overlapped.unwrap_err().to_string(),
                late.unwrap_err().to_string(),
                "{case}"
            );

            let current = f.user_of(&subject).await;
            assert_eq!(current.is_some(), signs_up_again, "{case}");
            assert!(current.is_none_or(|u| u.id != user_id && u.status == UserStatus::Active));
        }
    }

    // The same inside the store, between its own read and write. Here the two
    // requests meet by chance, and either may win.
    for round in 0..ROUNDS {
        let user_id = f.sign_in(&format!("deleted-at-once-{round}")).await;
        let suspension = status_patch(UserStatus::Suspended);
        let (deleted, suspended) = tokio::join!(
            f.users.delete_user(&user_id),
            f.users.update_user(&user_id, &suspension),
        );
        deleted.expect("delete");
        assert!(
            matches!(suspended, Ok(_) | Err(Error::InvalidRequest { .. })),
            "{suspended:?}"
        );
        assert_eq!(f.status_of(&user_id).await, UserStatus::Deleted);
    }

    let counts = f.users.count_by_status().await.expect("count_by_status");
    let count = |status: &str| counts.get(status).copied().unwrap_or(0);
    assert_eq!(
        (count("active"), count("suspended"), count("deleted")),
        (2, 0, 4 + ROUNDS)
    );
}

/// A suspended user is suspended again. Meanwhile they are reactivated and
/// sign in. That session does not outlive the second suspension.
pub async fn assert_overlapped_suspension_revokes_sessions(
    users: impl UserRepository + 'static,
    sessions: impl SessionRepository + 'static,
) {
    let f = Fixture::new(users, sessions);
    let user_id = f.sign_in("suspended-twice").await;
    set_status(&f.service, &user_id, UserStatus::Suspended)
        .await
        .expect("suspend");

    let reactivation = {
        let (service, provider) = (f.service.clone(), f.provider.clone());
        let user_id = user_id.clone();
        async move {
            set_status(&service, &user_id, UserStatus::Active)
                .await
                .expect("reactivate");
            sign_in(&service, &provider, "suspended-twice")
                .await
                .expect("sign in");
            let sessions = service.admin_list_user_sessions(&user_id).await;
            assert_eq!(sessions.expect("list").expect("user exists").len(), 1);
        }
    };
    let suspended = f
        .set_status_during(&user_id, UserStatus::Suspended, reactivation)
        .await
        .expect("suspend again");
    assert_eq!(suspended.status, UserStatus::Suspended);
    assert_eq!(f.status_of(&user_id).await, UserStatus::Suspended);

    let sessions = f.service.admin_list_user_sessions(&user_id).await;
    let sessions = sessions.expect("list sessions").expect("user exists");
    assert!(sessions.is_empty(), "a session survived: {sessions:?}");
}

/// A user is suspended or deleted while they are signing in, after the service
/// has found or registered them. The suspension or deletion is over before the
/// session is stored, so it cannot revoke it. The sign-in is refused and leaves
/// no session. If the user is active again by then, the sign-in succeeds, like
/// one that arrives after the reactivation.
pub async fn assert_overlapped_sign_in_is_refused(
    users: impl UserRepository + 'static,
    sessions: impl SessionRepository + 'static,
) {
    let f = Fixture::new(users, sessions);
    for registered in [true, false] {
        for end in [
            UserStatus::Suspended,
            UserStatus::Deleted,
            UserStatus::Active,
        ] {
            let case = format!("registered: {registered}, then {end:?}");
            let subject = format!("overtaken-{registered}-{end:?}");
            if registered {
                f.sign_in(&subject).await;
            }
            let status_change = {
                let (service, users) = (f.service.clone(), f.users.clone());
                let (subject, end) = (subject.clone(), end.clone());
                async move {
                    let user = users.get_user_by_external_id(&subject, PROVIDER).await;
                    let user_id = user.expect("read").expect("registered").id;
                    if end == UserStatus::Active {
                        set_status(&service, &user_id, UserStatus::Suspended)
                            .await
                            .expect("suspend");
                    }
                    set_status(&service, &user_id, end)
                        .await
                        .expect("set the status");
                }
            };
            *f.meanwhile.lock().await = Some(Box::pin(status_change));
            let signed_in = sign_in(&f.service, &f.provider, &subject).await;
            assert!(f.meanwhile.lock().await.is_none(), "nothing overlapped");
            match end {
                UserStatus::Suspended => assert!(
                    matches!(signed_in, Err(Error::UserSuspended { .. })),
                    "{case}: {signed_in:?}"
                ),
                UserStatus::Deleted => assert!(
                    matches!(signed_in, Err(Error::AccessDenied { .. })),
                    "{case}: {signed_in:?}"
                ),
                UserStatus::Active => {
                    signed_in.unwrap_or_else(|e| panic!("{case}: {e:?}"));
                }
            }
            if end != UserStatus::Deleted {
                let user_id = f.user_of(&subject).await.expect("not deleted").id;
                let live = f.service.admin_list_user_sessions(&user_id).await;
                assert_eq!(
                    live.expect("list").expect("not deleted").len(),
                    usize::from(end == UserStatus::Active),
                    "{case}"
                );
            }
        }
    }

    // The same without a fixed order. Both requests may be removing the session
    // at once, and that must not make either of them fail.
    for round in 0..ROUNDS {
        let subject = format!("overtaken-at-once-{round}");
        let user_id = f.sign_in(&subject).await;
        let (signed_in, suspended) = tokio::join!(
            sign_in(&f.service, &f.provider, &subject),
            set_status(&f.service, &user_id, UserStatus::Suspended),
        );
        suspended.expect("suspend");
        assert!(
            matches!(signed_in, Ok(_) | Err(Error::UserSuspended { .. })),
            "{signed_in:?}"
        );
        let live = f.service.admin_list_user_sessions(&user_id).await;
        assert!(live.expect("list").expect("not deleted").is_empty());
    }

    // A deleted user's sessions cannot be listed. The two that are left belong
    // to the users who were reactivated.
    let stats = f.service.admin_stats().await.expect("stats");
    assert_eq!(stats.sessions.active, 2);
}

/// A suspension has written the status when the sign-in looks again, but has not
/// revoked the sessions yet. The sign-in is refused and removes its own session.
/// If `sessions` is slow to do that, the suspension can be faster.
pub async fn assert_sign_in_is_refused_after_the_status_write(
    users: impl UserRepository + 'static,
    sessions: impl SessionRepository + 'static,
    subject: &str,
) {
    let f = Fixture::new(users, sessions);
    let user_id = f.sign_in(subject).await;
    let status_write = {
        let (users, user_id) = (f.users.clone(), user_id.clone());
        async move {
            users
                .update_user(&user_id, &status_patch(UserStatus::Suspended))
                .await
                .expect("suspend");
        }
    };
    *f.meanwhile.lock().await = Some(Box::pin(status_write));
    let signed_in = sign_in(&f.service, &f.provider, subject).await;
    assert!(
        matches!(signed_in, Err(Error::UserSuspended { .. })),
        "{signed_in:?}"
    );
    let live = f.service.admin_list_user_sessions(&user_id).await;
    assert!(live.expect("list").expect("not deleted").is_empty());
}

/// A deletion stops after it has written the status, and leaves two sessions,
/// the record of a replaced refresh token, and a code that has not been
/// redeemed. Revoking the user's sessions removes them, and can be repeated. The
/// person has signed up again meanwhile, and keeps that session.
pub async fn assert_stopped_deletion_can_be_finished(
    users: impl UserRepository + 'static,
    sessions: impl SessionRepository + 'static,
) {
    const SUBJECT: &str = "deletion-stopped";
    let registered = users
        .create_user(&NewUser {
            external_id: SUBJECT.to_string(),
            provider: PROVIDER.to_string(),
            email: None,
            display_name: None,
        })
        .await
        .expect("register");
    let user_id = registered.id;

    let now = oauth21_base_instant();
    let consent = seed_awaiting_consent(&sessions, SUBJECT, "code", now).await;
    let mut code = fixture_code(SUBJECT, &consent, now);
    code.user_id.clone_from(&user_id);
    let approved = sessions
        .approve_auth_transaction(&consent.tx_id, &fixture_nonce_hash(&consent), &code, now)
        .await
        .expect("approve");
    assert!(matches!(approved, AuthTxDecisionResult::Applied(_)));

    let mut config = Config::test_default();
    config.oauth21.enabled = true;
    let f = Fixture::with_config(users, sessions, config);
    assert_eq!(f.sign_in(SUBJECT).await, user_id);
    let tokens = sign_in(&f.service, &f.provider, SUBJECT)
        .await
        .expect("sign in");
    let refresh = async |token: Option<Secret<String>>| {
        f.service
            .refresh(RefreshRequest {
                refresh_token: token.expect("a refresh token").expose().clone(),
                ..RefreshRequest::default()
            })
            .await
    };
    let tokens = refresh(tokens.refresh_token).await.expect("refresh");

    f.users
        .update_user(&user_id, &status_patch(UserStatus::Deleted))
        .await
        .expect("write the status");
    let new_user_id = f.sign_in(SUBJECT).await;
    assert_ne!(new_user_id, user_id);
    let deleted = f.service.admin_delete_user(&operator(), &user_id).await;
    assert!(
        matches!(deleted, Err(Error::InvalidRequest { .. })),
        "{deleted:?}"
    );

    for left in [3, 0] {
        let revoked = f
            .service
            .admin_revoke_user_sessions(&operator(), &user_id, None)
            .await
            .expect("revoke");
        assert_eq!(revoked, left);
    }
    assert_eq!(f.status_of(&user_id).await, UserStatus::Deleted);
    refresh(tokens.refresh_token)
        .await
        .expect_err("the session is gone");

    let kept = f.service.admin_list_user_sessions(&new_user_id).await;
    assert_eq!(kept.expect("list").expect("not deleted").len(), 1);
    let stats = f.service.admin_stats().await.expect("stats");
    assert_eq!(stats.sessions.active, 1);
    assert_eq!((stats.users.active, stats.users.deleted), (1, 1));
}
