//! Overlapping status changes of one user, run through the real service
//! against any store.
//!
//! The service reads the user, and then the store reads them again and writes
//! the new status. These tests run another request to its end between the two
//! reads. [`Overlap`] makes that happen every time.

use std::future::Future;
use std::pin::Pin;

use oidc_exchange_core::config::Config;
use oidc_exchange_core::domain::{ClientAddr, OperatorAuthMechanism, OperatorPrincipal};
use oidc_exchange_core::service::exchange::{ExchangeCredential, ExchangeRequest};
use oidc_exchange_core::service::AppService;

use super::*;

const PROVIDER: &str = "mock";

/// How often two requests meet inside the store.
const ROUNDS: u64 = 10;

type Request = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A user store that runs the request in `meanwhile` inside the next
/// `get_user_by_id`, after reading the user and before returning them.
struct Overlap<U> {
    users: Arc<U>,
    meanwhile: Arc<Mutex<Option<Request>>>,
}

#[async_trait]
impl<U: UserRepository> UserRepository for Overlap<U> {
    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>> {
        let user = self.users.get_user_by_id(user_id).await?;
        let meanwhile = self.meanwhile.lock().await.take();
        if let Some(request) = meanwhile {
            request.await;
        }
        Ok(user)
    }

    async fn get_user_by_external_id(
        &self,
        external_id: &str,
        provider: &str,
    ) -> Result<Option<User>> {
        self.users
            .get_user_by_external_id(external_id, provider)
            .await
    }

    async fn create_user(&self, user: &NewUser) -> Result<User> {
        self.users.create_user(user).await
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
            Config::test_default(),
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
        sign_in(&self.service, &self.provider, subject).await;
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

async fn sign_in(service: &AppService, provider: &MockIdentityProvider, subject: &str) {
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
        .expect("sign in");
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
                        sign_in(&service, &provider, &subject).await;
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
            sign_in(&service, &provider, "suspended-twice").await;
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
