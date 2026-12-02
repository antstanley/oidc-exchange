use std::collections::HashMap;
use std::net::IpAddr;

use crate::time::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Maximum length of provider identifiers retained in rate-limit keys.
pub const MAX_RATE_LIMIT_PROVIDER_LEN: usize = 128;
/// Length of a SHA-256 hexadecimal digest used for subject rate-limit keys.
pub const SUBJECT_HASH_HEX_LEN: usize = 64;
/// Maximum length of a client-authored address retained in audit records.
pub const MAX_ASSERTED_CLIENT_ADDR_LEN: usize = 128;

use crate::domain::OperatorPrincipal;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// ULID
    pub id: String,
    #[serde(with = "crate::time::serde_rfc3339")]
    pub timestamp: Timestamp,
    pub severity: AuditSeverity,
    pub event_type: AuditEventType,
    /// User id if known — the subject of the action.
    pub actor: Option<String>,
    /// The operator principal that performed the action. Present on
    /// `/internal/*` operations (under the shared-secret compatibility
    /// mechanism it is present and explicitly `unattributed`), `None` on the
    /// exchange plane, where there is no operator.
    pub operator: Option<OperatorPrincipal>,
    pub provider: Option<String>,
    pub ip_address: Option<String>,
    pub ip_address_source: ClientAddrSource,
    pub user_agent: Option<String>,
    pub detail: HashMap<String, Value>,
    pub outcome: AuditOutcome,
}

/// Mapped to syslog severity levels (RFC 5424)
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Emergency = 0,
    Alert = 1,
    Critical = 2,
    Error = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
    Debug = 7,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    TokenExchange,
    TokenRefresh,
    TokenRevocation,
    SessionRevoked,
    AllSessionsRevoked,
    /// An operator permanently narrowed an `oauth_client` session family's
    /// granted scopes. Operator-attributed, mandatory channel, `Notice`.
    SessionScopesNarrowed,
    UserCreated,
    UserUpdated,
    UserSuspended,
    UserDeleted,
    ValidationFailed,
    RegistrationDenied,
    ProviderError,
    Unauthorized,
    ThrottleExceeded,
    /// A retired refresh-token generation was presented outside its grace
    /// window: the credential chain leaked, its family was revoked. Emitted at
    /// `AuditSeverity::Warning` so it survives the default emit threshold.
    RefreshTokenReuse,
    /// A rejected operator authentication: no credential presented.
    MissingCredential,
    /// A rejected operator authentication: credential failed verification.
    InvalidCredential,
    /// A rejected operator authentication: no mechanism usable/configured.
    NotConfigured,
    /// An infrastructure store fault surfaced while serving a request: an
    /// operational event about the deployment's health, not a judgement about
    /// a caller or credential — so it is deliberately not a [`SecurityEvent`]
    /// and never joins the closed security-outcome set.
    StoreError,
    /// `GET /authorize` persisted an OAuth 2.1 transaction and redirected
    /// upstream. Mandatory channel, `Info`.
    OauthAuthorizeStarted,
    /// An operator approved an OAuth 2.1 consent transaction. Mandatory
    /// channel, operator-attributed, `Notice`.
    OauthConsentApproved,
    /// An operator denied an OAuth 2.1 consent transaction. Mandatory
    /// channel, operator-attributed, `Notice`.
    OauthConsentDenied,
    /// An OAuth 2.1 authorization code was redeemed for a new `oauth_client`
    /// session family. Mandatory channel, `Info`.
    OauthCodeExchanged,
    /// An already-redeemed OAuth 2.1 authorization code was presented again;
    /// its session family was revoked. Mandatory channel, `Warning`.
    OauthCodeReplayDetected,
    /// A Client ID Metadata Document `client_id` was refused (URL, SSRF,
    /// fetch, document, or `redirect_uri` check). Mandatory channel,
    /// `Warning`; `detail.reason` carries the `CimdRejectionReason`.
    CimdFetchRejected,
}

/// The server's confidence in the address recorded on an audit event.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClientAddrSource {
    Peer,
    Forwarded,
    /// Read from the configured `session.location.ip_header` on a request
    /// whose peer is in `server.trusted_proxies`.
    Reported,
    Asserted,
    Unknown,
}

/// A client address together with how the service learned it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAddr {
    /// Observed directly by the server or supplied by the runtime platform.
    Peer(IpAddr),
    /// Read from a forwarded header only after a trusted proxy was established.
    Forwarded(IpAddr),
    /// Read from a configured header (`session.location.ip_header`) on a
    /// request whose observed peer is in `server.trusted_proxies`. Wins over
    /// `Forwarded` when both are available.
    Reported(IpAddr),
    /// Client-authored, length-bounded, and never eligible for rate limiting.
    Asserted(AssertedClientAddr),
    /// No usable address was available.
    Unknown,
}

/// A client-authored address that is safe to retain in audit records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertedClientAddr(String);

impl AssertedClientAddr {
    /// Validates and retains an asserted address only when it fits the audit bound.
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        (value.len() <= MAX_ASSERTED_CLIENT_ADDR_LEN).then_some(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Fail-closed default: with no usable address, provenance is `Unknown` — an
/// address that is never eligible as a rate-limit key. This lets the core
/// request structs (`RefreshRequest`, `RevokeRequest`) keep their
/// `#[derive(Default)]` while carrying the resolved provenance directly.
impl Default for ClientAddr {
    fn default() -> Self {
        Self::Unknown
    }
}

impl ClientAddr {
    /// Builds a bounded client-authored address for audit-only use.
    pub fn asserted(value: impl Into<String>) -> Option<Self> {
        AssertedClientAddr::new(value).map(Self::Asserted)
    }

    pub fn source(&self) -> ClientAddrSource {
        match self {
            Self::Peer(_) => ClientAddrSource::Peer,
            Self::Forwarded(_) => ClientAddrSource::Forwarded,
            Self::Reported(_) => ClientAddrSource::Reported,
            Self::Asserted(_) => ClientAddrSource::Asserted,
            Self::Unknown => ClientAddrSource::Unknown,
        }
    }

    pub fn audit_address(&self) -> Option<String> {
        match self {
            Self::Peer(address) | Self::Forwarded(address) | Self::Reported(address) => {
                Some(address.to_string())
            }
            Self::Asserted(value) => Some(value.as_str().to_owned()),
            Self::Unknown => None,
        }
    }

    /// Returns an address that the server established and may safely use as a rate key.
    pub fn rate_limit_key(&self) -> Option<IpAddr> {
        match self {
            Self::Peer(address) | Self::Forwarded(address) | Self::Reported(address) => {
                Some(*address)
            }
            Self::Asserted(_) | Self::Unknown => None,
        }
    }
}

/// The authentication and authorization outcomes that always carry fixed audit metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityEvent {
    AuthenticationSucceeded {
        kind: AuthenticationKind,
    },
    AuthenticationFailed,
    RegistrationDenied,
    PrincipalSuspended,
    PrincipalCreated,
    SessionRevoked,
    SessionsRevoked,
    ProviderRejected,
    AdminMutation {
        kind: AdminMutationKind,
    },
    /// A rejected `/internal/*` operator authentication, with its closed
    /// failure reason. Renders as [`AuditEventType::Unauthorized`].
    OperatorAuthenticationFailed {
        reason: crate::domain::operator::OperatorAuthFailureReason,
    },
    /// A refresh-token family revoked because a retired generation was
    /// re-presented. A security outcome on the mandatory channel: an attack
    /// signal no configured `emit_threshold` may drop.
    RefreshTokenReuse,
    ThrottleExceeded,
    /// `GET /authorize` started an OAuth 2.1 transaction. Renders as
    /// [`AuditEventType::OauthAuthorizeStarted`] at `Info`.
    OauthAuthorizeStarted,
    /// An OAuth 2.1 authorization code was redeemed. Renders as
    /// [`AuditEventType::OauthCodeExchanged`] at `Info`.
    OauthCodeExchanged,
    /// A consumed OAuth 2.1 authorization code was replayed and its family
    /// revoked. Renders as [`AuditEventType::OauthCodeReplayDetected`] at
    /// `Warning`, with outcome
    /// `AuditOutcome::Failure(AuditFailure::OauthCodeReplayDetected)`.
    OauthCodeReplayDetected,
    /// A CIMD `client_id` was refused. Renders as
    /// [`AuditEventType::CimdFetchRejected`] at `Warning`, with outcome
    /// `AuditOutcome::Failure(AuditFailure::CimdFetchRejected)`; the emitter
    /// supplies `detail.reason` and `detail.client_id` via
    /// [`crate::domain::cimd_audit_detail`].
    CimdFetchRejected {
        reason: crate::domain::CimdRejectionReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationKind {
    Exchange,
    Refresh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminMutationKind {
    Created,
    Updated,
    Suspended,
    Deleted,
    /// An operator revoked one of a user's sessions. Renders as
    /// [`AuditEventType::SessionRevoked`], distinct from the top-level
    /// [`SecurityEvent::SessionRevoked`] that `POST /revoke` emits.
    SessionRevoked,
    /// An operator revoked all of a user's sessions. Renders as
    /// [`AuditEventType::AllSessionsRevoked`].
    SessionsRevoked,
    /// An operator narrowed an `oauth_client` session's granted scopes.
    /// Renders as [`AuditEventType::SessionScopesNarrowed`].
    SessionScopesNarrowed,
    /// An operator approved an OAuth 2.1 consent transaction on the host
    /// application's behalf. Renders as [`AuditEventType::OauthConsentApproved`].
    OauthConsentApproved,
    /// An operator denied an OAuth 2.1 consent transaction on the host
    /// application's behalf. Renders as [`AuditEventType::OauthConsentDenied`].
    OauthConsentDenied,
}

impl SecurityEvent {
    pub fn severity(self) -> AuditSeverity {
        match self {
            Self::AuthenticationSucceeded { .. }
            | Self::SessionRevoked
            | Self::OauthAuthorizeStarted
            | Self::OauthCodeExchanged => AuditSeverity::Info,
            Self::AuthenticationFailed
            | Self::RegistrationDenied
            | Self::PrincipalSuspended
            | Self::ProviderRejected
            | Self::OperatorAuthenticationFailed { .. }
            | Self::RefreshTokenReuse
            | Self::ThrottleExceeded
            | Self::OauthCodeReplayDetected
            | Self::CimdFetchRejected { .. } => AuditSeverity::Warning,
            Self::PrincipalCreated | Self::SessionsRevoked | Self::AdminMutation { .. } => {
                AuditSeverity::Notice
            }
        }
    }

    pub fn event_type(self) -> AuditEventType {
        match self {
            Self::AuthenticationSucceeded {
                kind: AuthenticationKind::Exchange,
            } => AuditEventType::TokenExchange,
            Self::AuthenticationSucceeded {
                kind: AuthenticationKind::Refresh,
            } => AuditEventType::TokenRefresh,
            Self::AuthenticationFailed => AuditEventType::ValidationFailed,
            Self::RegistrationDenied => AuditEventType::RegistrationDenied,
            Self::PrincipalSuspended => AuditEventType::UserSuspended,
            Self::PrincipalCreated => AuditEventType::UserCreated,
            Self::SessionRevoked => AuditEventType::TokenRevocation,
            Self::SessionsRevoked => AuditEventType::AllSessionsRevoked,
            Self::ProviderRejected => AuditEventType::ProviderError,
            Self::AdminMutation {
                kind: AdminMutationKind::Created,
            } => AuditEventType::UserCreated,
            Self::AdminMutation {
                kind: AdminMutationKind::Updated,
            } => AuditEventType::UserUpdated,
            Self::AdminMutation {
                kind: AdminMutationKind::Suspended,
            } => AuditEventType::UserSuspended,
            Self::AdminMutation {
                kind: AdminMutationKind::Deleted,
            } => AuditEventType::UserDeleted,
            Self::AdminMutation {
                kind: AdminMutationKind::SessionRevoked,
            } => AuditEventType::SessionRevoked,
            Self::AdminMutation {
                kind: AdminMutationKind::SessionsRevoked,
            } => AuditEventType::AllSessionsRevoked,
            Self::AdminMutation {
                kind: AdminMutationKind::SessionScopesNarrowed,
            } => AuditEventType::SessionScopesNarrowed,
            Self::AdminMutation {
                kind: AdminMutationKind::OauthConsentApproved,
            } => AuditEventType::OauthConsentApproved,
            Self::AdminMutation {
                kind: AdminMutationKind::OauthConsentDenied,
            } => AuditEventType::OauthConsentDenied,
            Self::OperatorAuthenticationFailed { .. } => AuditEventType::Unauthorized,
            Self::RefreshTokenReuse => AuditEventType::RefreshTokenReuse,
            Self::ThrottleExceeded => AuditEventType::ThrottleExceeded,
            Self::OauthAuthorizeStarted => AuditEventType::OauthAuthorizeStarted,
            Self::OauthCodeExchanged => AuditEventType::OauthCodeExchanged,
            Self::OauthCodeReplayDetected => AuditEventType::OauthCodeReplayDetected,
            Self::CimdFetchRejected { .. } => AuditEventType::CimdFetchRejected,
        }
    }

    /// Builds an audit event with classifications fixed by this closed enum.
    #[allow(clippy::too_many_arguments)]
    pub fn into_audit_event(
        self,
        outcome: AuditOutcome,
        actor: Option<String>,
        provider: Option<String>,
        client_addr: ClientAddr,
        user_agent: Option<String>,
    ) -> AuditEvent {
        AuditEvent {
            id: ulid::Ulid::generate().to_string(),
            timestamp: Timestamp::now(),
            severity: self.severity(),
            event_type: self.event_type(),
            actor,
            // A security event never carries an operator identity: the flows
            // that emit one either have no operator (exchange plane) or have
            // not yet established who the operator is (rejected admin auth).
            operator: None,
            provider,
            ip_address: client_addr.audit_address(),
            ip_address_source: client_addr.source(),
            user_agent,
            detail: HashMap::new(),
            outcome,
        }
    }
}

/// SHA-256 hex digest of an upstream subject suitable for durable audit metadata.
pub fn subject_hash(subject: &str) -> String {
    hex::encode(Sha256::digest(subject.as_bytes()))
}

/// A bounded, non-raw identity for one rate-limit bucket.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RateLimitKey {
    ClientAddr(IpAddr),
    /// A separate bucket for failed authentication attempts from a trusted client address.
    ClientAddrFailure(IpAddr),
    /// Failed `/internal/*` operator authentications from one peer address.
    /// Kept distinct from every exchange-plane key so a burst of anonymous
    /// public traffic can never exhaust the operator budget and lock an
    /// administrator out of the plane they would use to respond to it.
    OperatorAuth(IpAddr),
    Subject {
        provider: Option<String>,
        subject_hash: String,
    },
    Provider(String),
}

impl RateLimitKey {
    /// Builds a failed-authentication bucket from a server-established client address.
    pub fn client_addr_failure(client_addr: &ClientAddr) -> Option<Self> {
        client_addr.rate_limit_key().map(Self::ClientAddrFailure)
    }

    /// Builds a provider bucket only when the identifier is bounded.
    pub fn provider(provider: impl Into<String>) -> Option<Self> {
        let provider = provider.into();
        (provider.len() <= MAX_RATE_LIMIT_PROVIDER_LEN).then_some(Self::Provider(provider))
    }

    /// Builds a subject bucket from its raw subject without retaining that value.
    pub fn subject(provider: Option<&str>, subject: &str) -> Option<Self> {
        let provider = match provider {
            Some(provider) if provider.len() > MAX_RATE_LIMIT_PROVIDER_LEN => return None,
            Some(provider) => Some(provider.to_owned()),
            None => None,
        };
        Some(Self::Subject {
            provider,
            subject_hash: subject_hash(subject),
        })
    }

    /// Validates an externally supplied subject digest without accepting raw subjects.
    pub fn subject_hashed(provider: Option<String>, subject_hash: String) -> Option<Self> {
        if provider
            .as_ref()
            .is_some_and(|provider| provider.len() > MAX_RATE_LIMIT_PROVIDER_LEN)
            || subject_hash.len() != SUBJECT_HASH_HEX_LEN
            || !subject_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        Some(Self::Subject {
            provider,
            subject_hash,
        })
    }
}

/// The result of consuming one unit from a rate-limit bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allow,
    Deny { retry_after_secs: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditFailure {
    AuthenticationFailed,
    RegistrationDenied,
    PrincipalSuspended,
    ProviderRejected,
    ThrottleExceeded,
    /// A retired refresh-token generation was presented outside its grace
    /// window: the credential chain leaked, its family was revoked. Emitted at
    /// `AuditSeverity::Warning` so it survives the default emit threshold.
    RefreshTokenReuse,
    /// A rejected operator authentication: no credential presented.
    MissingCredential,
    /// A rejected operator authentication: credential failed verification.
    InvalidCredential,
    /// A rejected operator authentication: no mechanism usable/configured.
    NotConfigured,
    /// An infrastructure store fault: the backing store failed, so the
    /// operation's outcome names the fault rather than a caller's error.
    StoreError,
    /// An already-redeemed OAuth 2.1 authorization code was presented again;
    /// the session family it created was revoked.
    OauthCodeReplayDetected,
    /// A Client ID Metadata Document `client_id` was refused.
    CimdFetchRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditOutcome {
    Success,
    Failure(AuditFailure),
}

impl Serialize for AuditOutcome {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;

        match self {
            AuditOutcome::Success => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("status", "success")?;
                map.end()
            }
            AuditOutcome::Failure(reason) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("status", "failure")?;
                map.serialize_entry("reason", reason)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for AuditOutcome {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, Visitor};
        use std::fmt;

        struct AuditOutcomeVisitor;

        impl<'de> Visitor<'de> for AuditOutcomeVisitor {
            type Value = AuditOutcome;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a map with 'status' key")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut status: Option<String> = None;
                let mut reason: Option<AuditFailure> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "status" => {
                            status = Some(map.next_value()?);
                        }
                        "reason" => {
                            reason = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }

                let status = status.ok_or_else(|| de::Error::missing_field("status"))?;
                match status.as_str() {
                    "success" => Ok(AuditOutcome::Success),
                    "failure" => {
                        let reason = reason.ok_or_else(|| de::Error::missing_field("reason"))?;
                        Ok(AuditOutcome::Failure(reason))
                    }
                    other => Err(de::Error::unknown_variant(other, &["success", "failure"])),
                }
            }
        }

        deserializer.deserialize_map(AuditOutcomeVisitor)
    }
}
