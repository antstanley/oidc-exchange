use axum::extract::{Extension, FromRequest, State};
use axum::response::IntoResponse;
use axum::{Form, Json};
use serde::Deserialize;

use crate::error::ApiError;
use crate::middleware::audit_context::AuditContext;
use crate::state::AppState;
use oidc_exchange_core::error::Error;
use oidc_exchange_core::secret::Secret;
use oidc_exchange_core::service::exchange::{ExchangeCredential, ExchangeRequest};
use oidc_exchange_core::service::oauth21::OAuthCodeExchangeRequest;
use oidc_exchange_core::service::refresh::RefreshRequest;

/// The untrusted flattened wire shape of the `POST /token` body. It carries
/// every known parameter as an `Option` so the per-grant parser below can
/// classify them; `grant_type` itself stays a required `String` because the
/// extractor (`FromRequest` impl below) classifies its absence as
/// `invalid_request` instead of relaxing the wire field to `Option<String>`
/// — moving a required parameter to `Option` is exactly the shape of the
/// original grant-confusion regression.
#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub provider: Option<String>,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    /// Provider access token co-issued with a directly-presented ID token.
    /// Bearer credential: bound once by the core's `at_hash` check, never
    /// logged or persisted.
    pub provider_access_token: Option<String>,
    /// RFC 8707 resource indicator. Accepted only on `refresh_token`; on an
    /// exchange grant it is `invalid_target`.
    pub resource: Option<String>,
    /// OAuth 2.1 client identifier. Accepted only on `refresh_token`.
    pub client_id: Option<String>,
    /// Space-delimited requested scopes. Accepted only on `refresh_token`.
    pub scope: Option<String>,
    /// OAuth 2.1 PKCE verifier (RFC 7636 §4.5). Recognised only when
    /// `oauth21.enabled`, and then only on the OAuth 2.1
    /// `authorization_code` grant; ignored like any unknown parameter
    /// otherwise.
    pub code_verifier: Option<String>,
}

/// All-optional mirror of `TokenForm` used only inside the extractor: a body
/// without `grant_type` must deserialize successfully here so the extractor
/// can emit the specified `400 invalid_request` envelope instead of axum's
/// default `422` plain-text form rejection.
#[derive(Deserialize)]
struct RawTokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    provider: Option<String>,
    refresh_token: Option<String>,
    id_token: Option<String>,
    provider_access_token: Option<String>,
    resource: Option<String>,
    client_id: Option<String>,
    scope: Option<String>,
    code_verifier: Option<String>,
}

impl TryFrom<RawTokenForm> for TokenForm {
    type Error = ApiError;

    fn try_from(raw: RawTokenForm) -> Result<Self, Self::Error> {
        let grant_type = raw.grant_type.ok_or_else(|| {
            ApiError::Domain(Error::InvalidRequest {
                reason: "missing required parameter: grant_type".to_string(),
            })
        })?;
        Ok(TokenForm {
            grant_type,
            code: raw.code,
            redirect_uri: raw.redirect_uri,
            provider: raw.provider,
            refresh_token: raw.refresh_token,
            id_token: raw.id_token,
            provider_access_token: raw.provider_access_token,
            resource: raw.resource,
            client_id: raw.client_id,
            scope: raw.scope,
            code_verifier: raw.code_verifier,
        })
    }
}

impl<S> FromRequest<S> for TokenForm
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        // Any rejection from the form extraction itself (missing body, wrong
        // content type, malformed percent-encoding) is reported in the OAuth
        // error envelope too: the endpoint never answers with axum's
        // plain-text rejections. The detail stays server-side-generic — the
        // body is untrusted client input, not an internal failure.
        let Form(raw) = Form::<RawTokenForm>::from_request(req, state)
            .await
            .map_err(|_| {
                ApiError::Domain(Error::InvalidRequest {
                    reason: "malformed request body: expected a urlencoded form".to_string(),
                })
            })?;
        TokenForm::try_from(raw)
    }
}

/// The declared grant with its closed parameter set, produced only when the
/// form matches the per-grant table exactly. This is the type the handler
/// dispatches on — the declared `grant_type` alone selects the flow, and a
/// field belonging to a different grant can never reach the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenGrant {
    AuthorizationCode {
        provider: String,
        code: String,
        redirect_uri: String,
    },
    IdTokenAssertion {
        provider: String,
        id_token: String,
        /// Provider access token co-issued with the presented ID token,
        /// carried only so the core's `at_hash` binding control can verify
        /// it. Bearer credential: never logged, never persisted.
        provider_access_token: Option<String>,
    },
    /// The OAuth 2.1 `authorization_code` grant (`provider` absent, only
    /// when `oauth21.enabled`): a public PKCE client redeeming a code minted
    /// by `/internal/oauth/transactions/{txId}/approve`.
    OAuthAuthorizationCode {
        code: String,
        code_verifier: String,
        redirect_uri: String,
        client_id: String,
        resource: String,
    },
    RefreshToken {
        refresh_token: String,
        /// RFC 8707 resource indicator; must equal the family's audience.
        resource: Option<String>,
        /// Required for an `oauth_client` family, refused for `first_party`.
        client_id: Option<String>,
        /// Requested scopes; narrows only the minted access token.
        scope: Option<String>,
    },
}

/// Per-grant parameter table, applied exactly as specified:
///
/// | `grant_type`        | required                            | rejected if present                          |
/// |---------------------|-------------------------------------|----------------------------------------------|
/// | `authorization_code`| `provider`, `code`, `redirect_uri`  | `id_token`, `refresh_token`, `provider_access_token`, `resource` (`invalid_target`), `client_id`, `scope` |
/// | `id_token`          | `provider`, `id_token` (+ optional `provider_access_token`) | `code`, `redirect_uri`, `refresh_token`, `resource` (`invalid_target`), `client_id`, `scope` |
/// | `refresh_token`     | `refresh_token` (+ optional `resource`, `client_id`, `scope`) | `provider`, `code`, `redirect_uri`, `id_token`, `provider_access_token` |
///
/// Cross-grant fields are rejected (not ignored) before required members are
/// checked, because the closed-set rule is unconditional. A `resource` on an
/// exchange grant is checked first of all and is `invalid_target`: first-party
/// exchange can never target an `[oauth21.resources.*]` audience. Parameters outside
/// the known set are ignored by `TokenForm`'s deserialization (no
/// `deny_unknown_fields`). Present-but-unrecognized `grant_type` values —
/// including the empty string — are `unsupported_grant_type`.
impl TryFrom<TokenForm> for TokenGrant {
    type Error = ApiError;

    /// The table above with the OAuth 2.1 server disabled.
    fn try_from(form: TokenForm) -> Result<Self, Self::Error> {
        Self::parse(form, false)
    }
}

impl TokenGrant {
    /// Apply the per-grant table. With `oauth21_enabled`, `authorization_code`
    /// dispatches on `provider`: present → first-party (additionally
    /// rejecting `code_verifier`); absent → OAuth 2.1, requiring `code`,
    /// `code_verifier`, `redirect_uri`, `client_id`, and `resource` and
    /// rejecting `id_token`, `refresh_token`, `provider_access_token`, and
    /// `scope`. `code_verifier` is then also rejected on the `id_token` and
    /// `refresh_token` grants. Disabled, `code_verifier` is not recognised
    /// (ignored) and `authorization_code` always requires `provider`.
    pub fn parse(form: TokenForm, oauth21_enabled: bool) -> Result<Self, ApiError> {
        const AUTHORIZATION_CODE: &str = "authorization_code";
        const ID_TOKEN: &str = "id_token";
        const REFRESH_TOKEN: &str = "refresh_token";

        let missing = |name: &str| {
            ApiError::Domain(Error::InvalidRequest {
                reason: format!("missing required parameter: {name}"),
            })
        };
        let cross_grant = |name: &str, grant: &str| {
            ApiError::Domain(Error::InvalidRequest {
                reason: format!("{name} is not a parameter of the {grant} grant"),
            })
        };

        let exchange_extras = |form: &TokenForm, grant: &str| -> Result<(), ApiError> {
            if form.resource.is_some() {
                return Err(ApiError::Domain(Error::InvalidTarget {
                    reason: format!("resource is not accepted on the {grant} grant"),
                }));
            }
            if form.client_id.is_some() {
                return Err(cross_grant("client_id", grant));
            }
            if form.scope.is_some() {
                return Err(cross_grant("scope", grant));
            }
            Ok(())
        };

        // Disabled, the PKCE verifier is outside the recognised set.
        let code_verifier = if oauth21_enabled {
            form.code_verifier.clone()
        } else {
            None
        };

        match form.grant_type.as_str() {
            AUTHORIZATION_CODE if oauth21_enabled && form.provider.is_none() => {
                for (present, name) in [
                    (form.id_token.is_some(), "id_token"),
                    (form.refresh_token.is_some(), "refresh_token"),
                    (
                        form.provider_access_token.is_some(),
                        "provider_access_token",
                    ),
                    (form.scope.is_some(), "scope"),
                ] {
                    if present {
                        return Err(cross_grant(name, AUTHORIZATION_CODE));
                    }
                }
                let code = form.code.ok_or_else(|| missing("code"))?;
                let code_verifier = code_verifier.ok_or_else(|| missing("code_verifier"))?;
                let redirect_uri = form.redirect_uri.ok_or_else(|| missing("redirect_uri"))?;
                let client_id = form.client_id.ok_or_else(|| missing("client_id"))?;
                let resource = form.resource.ok_or_else(|| missing("resource"))?;
                Ok(TokenGrant::OAuthAuthorizationCode {
                    code,
                    code_verifier,
                    redirect_uri,
                    client_id,
                    resource,
                })
            }
            AUTHORIZATION_CODE => {
                exchange_extras(&form, AUTHORIZATION_CODE)?;
                if code_verifier.is_some() {
                    return Err(cross_grant("code_verifier", AUTHORIZATION_CODE));
                }
                if form.id_token.is_some() {
                    return Err(cross_grant("id_token", AUTHORIZATION_CODE));
                }
                if form.refresh_token.is_some() {
                    return Err(cross_grant("refresh_token", AUTHORIZATION_CODE));
                }
                if form.provider_access_token.is_some() {
                    return Err(cross_grant("provider_access_token", AUTHORIZATION_CODE));
                }
                let provider = form.provider.ok_or_else(|| missing("provider"))?;
                let code = form.code.ok_or_else(|| missing("code"))?;
                let redirect_uri = form.redirect_uri.ok_or_else(|| missing("redirect_uri"))?;
                Ok(TokenGrant::AuthorizationCode {
                    provider,
                    code,
                    redirect_uri,
                })
            }
            ID_TOKEN => {
                exchange_extras(&form, ID_TOKEN)?;
                if code_verifier.is_some() {
                    return Err(cross_grant("code_verifier", ID_TOKEN));
                }
                if form.code.is_some() {
                    return Err(cross_grant("code", ID_TOKEN));
                }
                if form.redirect_uri.is_some() {
                    return Err(cross_grant("redirect_uri", ID_TOKEN));
                }
                if form.refresh_token.is_some() {
                    return Err(cross_grant("refresh_token", ID_TOKEN));
                }
                let provider = form.provider.ok_or_else(|| missing("provider"))?;
                let id_token = form.id_token.ok_or_else(|| missing("id_token"))?;
                Ok(TokenGrant::IdTokenAssertion {
                    provider,
                    id_token,
                    provider_access_token: form.provider_access_token,
                })
            }
            REFRESH_TOKEN => {
                if form.provider.is_some() {
                    return Err(cross_grant("provider", REFRESH_TOKEN));
                }
                if form.code.is_some() {
                    return Err(cross_grant("code", REFRESH_TOKEN));
                }
                if form.redirect_uri.is_some() {
                    return Err(cross_grant("redirect_uri", REFRESH_TOKEN));
                }
                if form.id_token.is_some() {
                    return Err(cross_grant("id_token", REFRESH_TOKEN));
                }
                if form.provider_access_token.is_some() {
                    return Err(cross_grant("provider_access_token", REFRESH_TOKEN));
                }
                if code_verifier.is_some() {
                    return Err(cross_grant("code_verifier", REFRESH_TOKEN));
                }
                // An empty value is as unusable as an absent one, and
                // `AppService::refresh` asserts a non-empty token.
                let refresh_token = form
                    .refresh_token
                    .filter(|token| !token.is_empty())
                    .ok_or_else(|| missing("refresh_token"))?;
                Ok(TokenGrant::RefreshToken {
                    refresh_token,
                    resource: form.resource,
                    client_id: form.client_id,
                    scope: form.scope,
                })
            }
            // Present but unrecognized (including empty) — RFC 6749 §5.2
            // classifies this as an unsupported grant, not a missing one.
            _ => Err(ApiError::UnsupportedGrantType),
        }
    }
}

pub async fn token_handler(
    State(state): State<AppState>,
    Extension(audit_ctx): Extension<AuditContext>,
    form: TokenForm,
) -> Result<impl IntoResponse, ApiError> {
    // The grants switch gates exposure, and it gates it up front: when the
    // direct ID-token grant is disabled, a request carrying an `id_token`
    // field is rejected as `unsupported_grant_type` whatever `grant_type`
    // declares, so field-presence branch selection cannot evade the switch.
    // The gate lives in this handler (not the core) because
    // `unsupported_grant_type` is a server-layer error class, and this handler
    // is shared by the server, Lambda, and FFI runtimes via `build_router`.
    if form.id_token.is_some() && !state.config.grants.id_token {
        return Err(ApiError::UnsupportedGrantType);
    }

    // Parse/validate at the boundary: everything below this line sees a
    // coherent declared grant, so neither provider port is reachable for a
    // request whose fields disagree with its declared grant.
    let grant = TokenGrant::parse(form, state.config.oauth21.enabled)?;
    match grant {
        TokenGrant::AuthorizationCode {
            provider,
            code,
            redirect_uri,
        } => {
            let result = state
                .service
                .exchange(ExchangeRequest {
                    credential: ExchangeCredential::AuthorizationCode { code, redirect_uri },
                    provider,
                    provider_access_token: None,
                    client_addr: audit_ctx.client_addr.clone(),
                    user_agent: audit_ctx.user_agent.clone(),
                    device_id: audit_ctx.device_id.clone(),
                    location: audit_ctx.location.clone(),
                })
                .await?;
            Ok(Json(result))
        }
        TokenGrant::IdTokenAssertion {
            provider,
            id_token,
            provider_access_token,
        } => {
            let result = state
                .service
                .exchange(ExchangeRequest {
                    credential: ExchangeCredential::IdTokenAssertion { id_token },
                    provider,
                    provider_access_token,
                    client_addr: audit_ctx.client_addr.clone(),
                    user_agent: audit_ctx.user_agent.clone(),
                    device_id: audit_ctx.device_id.clone(),
                    location: audit_ctx.location.clone(),
                })
                .await?;
            Ok(Json(result))
        }
        TokenGrant::OAuthAuthorizationCode {
            code,
            code_verifier,
            redirect_uri,
            client_id,
            resource,
        } => {
            // Public clients only: any `Authorization` header is ignored.
            let result = state
                .service
                .oauth_exchange_code(OAuthCodeExchangeRequest {
                    code: Secret::new(code),
                    code_verifier: Secret::new(code_verifier),
                    redirect_uri,
                    client_id,
                    resource,
                    client_addr: audit_ctx.client_addr.clone(),
                    user_agent: audit_ctx.user_agent.clone(),
                    device_id: audit_ctx.device_id.clone(),
                    location: audit_ctx.location.clone(),
                })
                .await?;
            Ok(Json(result))
        }
        TokenGrant::RefreshToken {
            refresh_token,
            resource,
            client_id,
            scope,
        } => {
            let result = state
                .service
                .refresh(RefreshRequest {
                    refresh_token,
                    client_addr: audit_ctx.client_addr.clone(),
                    user_agent: audit_ctx.user_agent.clone(),
                    device_id: audit_ctx.device_id.clone(),
                    resource,
                    client_id,
                    scope,
                })
                .await?;
            Ok(Json(result))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `TokenForm` carrying only `grant_type`, with every known parameter
    /// absent — the base for per-case builder calls in the table tests.
    fn form_with_grant(grant_type: &str) -> TokenForm {
        TokenForm {
            grant_type: grant_type.to_string(),
            code: None,
            redirect_uri: None,
            provider: None,
            refresh_token: None,
            id_token: None,
            provider_access_token: None,
            resource: None,
            client_id: None,
            scope: None,
            code_verifier: None,
        }
    }

    fn expect_missing(form: TokenForm, name: &str) {
        match TokenGrant::try_from(form) {
            Err(ApiError::Domain(Error::InvalidRequest { reason })) => assert_eq!(
                reason,
                format!("missing required parameter: {name}"),
                "error_description must name the missing parameter exactly"
            ),
            other => panic!("expected missing-{name} invalid_request, got: {other:?}"),
        }
    }

    fn expect_cross_grant(form: TokenForm, name: &str, grant: &str) {
        match TokenGrant::try_from(form) {
            Err(ApiError::Domain(Error::InvalidRequest { reason })) => assert_eq!(
                reason,
                format!("{name} is not a parameter of the {grant} grant"),
                "error_description must name the offending parameter and the declared grant"
            ),
            other => panic!("expected cross-grant {name}/{grant} invalid_request, got: {other:?}"),
        }
    }

    #[test]
    fn authorization_code_parses_with_closed_parameter_set() {
        let mut form = form_with_grant("authorization_code");
        form.provider = Some("google".to_string());
        form.code = Some("abc".to_string());
        form.redirect_uri = Some("https://app.example.com/cb".to_string());
        // Unknown parameters outside the known set are ignored by design.
        let grant = TokenGrant::try_from(form).expect("complete authorization_code form parses");
        assert_eq!(
            grant,
            TokenGrant::AuthorizationCode {
                provider: "google".to_string(),
                code: "abc".to_string(),
                redirect_uri: "https://app.example.com/cb".to_string(),
            }
        );
    }

    #[test]
    fn authorization_code_rejects_each_cross_grant_field() {
        for (field, value) in [("id_token", "fake.id.token"), ("refresh_token", "rt-1")] {
            let mut form = form_with_grant("authorization_code");
            form.provider = Some("google".to_string());
            form.code = Some("abc".to_string());
            form.redirect_uri = Some("https://app.example.com/cb".to_string());
            match field {
                "id_token" => form.id_token = Some(value.to_string()),
                "refresh_token" => form.refresh_token = Some(value.to_string()),
                other => panic!("unexpected field {other}"),
            }
            expect_cross_grant(form, field, "authorization_code");
        }
    }

    #[test]
    fn authorization_code_requires_provider_code_and_redirect_uri() {
        expect_missing(form_with_grant("authorization_code"), "provider");

        let mut form = form_with_grant("authorization_code");
        form.provider = Some("google".to_string());
        expect_missing(form, "code");

        let mut form = form_with_grant("authorization_code");
        form.provider = Some("google".to_string());
        form.code = Some("abc".to_string());
        expect_missing(form, "redirect_uri");
    }

    #[test]
    fn id_token_grant_parses_and_rejects_cross_grant_fields() {
        let mut form = form_with_grant("id_token");
        form.provider = Some("google".to_string());
        form.id_token = Some("fake.id.token".to_string());
        let grant = TokenGrant::try_from(form).expect("complete id_token form parses");
        assert_eq!(
            grant,
            TokenGrant::IdTokenAssertion {
                provider: "google".to_string(),
                id_token: "fake.id.token".to_string(),
                provider_access_token: None,
            }
        );

        for (field, value) in [
            ("code", "abc"),
            ("redirect_uri", "https://app.example.com/cb"),
            ("refresh_token", "rt-1"),
        ] {
            let mut form = form_with_grant("id_token");
            form.provider = Some("google".to_string());
            form.id_token = Some("fake.id.token".to_string());
            match field {
                "code" => form.code = Some(value.to_string()),
                "redirect_uri" => form.redirect_uri = Some(value.to_string()),
                "refresh_token" => form.refresh_token = Some(value.to_string()),
                other => panic!("unexpected field {other}"),
            }
            expect_cross_grant(form, field, "id_token");
        }
    }

    #[test]
    fn id_token_grant_requires_provider_and_id_token() {
        expect_missing(form_with_grant("id_token"), "provider");

        let mut form = form_with_grant("id_token");
        form.provider = Some("google".to_string());
        expect_missing(form, "id_token");
    }

    #[test]
    fn refresh_grant_parses_and_rejects_cross_grant_fields() {
        let mut form = form_with_grant("refresh_token");
        form.refresh_token = Some("rt-1".to_string());
        let grant = TokenGrant::try_from(form).expect("complete refresh_token form parses");
        assert_eq!(
            grant,
            TokenGrant::RefreshToken {
                refresh_token: "rt-1".to_string(),
                resource: None,
                client_id: None,
                scope: None,
            }
        );

        for (field, value) in [
            ("provider", "google"),
            ("code", "abc"),
            ("redirect_uri", "https://app.example.com/cb"),
            ("id_token", "fake.id.token"),
        ] {
            let mut form = form_with_grant("refresh_token");
            form.refresh_token = Some("rt-1".to_string());
            match field {
                "provider" => form.provider = Some(value.to_string()),
                "code" => form.code = Some(value.to_string()),
                "redirect_uri" => form.redirect_uri = Some(value.to_string()),
                "id_token" => form.id_token = Some(value.to_string()),
                other => panic!("unexpected field {other}"),
            }
            expect_cross_grant(form, field, "refresh_token");
        }

        expect_missing(form_with_grant("refresh_token"), "refresh_token");
        // `refresh_token=` (present but empty) is missing, not a panic.
        let mut empty = form_with_grant("refresh_token");
        empty.refresh_token = Some(String::new());
        expect_missing(empty, "refresh_token");
    }

    #[test]
    fn refresh_grant_forwards_resource_client_id_and_scope() {
        let mut form = form_with_grant("refresh_token");
        form.refresh_token = Some("rt-1".to_string());
        form.resource = Some("https://mcp.example.com".to_string());
        form.client_id = Some("client-1".to_string());
        form.scope = Some("mcp:read".to_string());
        assert_eq!(
            TokenGrant::try_from(form).expect("parses"),
            TokenGrant::RefreshToken {
                refresh_token: "rt-1".to_string(),
                resource: Some("https://mcp.example.com".to_string()),
                client_id: Some("client-1".to_string()),
                scope: Some("mcp:read".to_string()),
            }
        );
    }

    #[test]
    fn exchange_grants_refuse_resource_as_invalid_target_before_anything_else() {
        for grant in ["authorization_code", "id_token"] {
            // Even an otherwise-incomplete form reports the resource first.
            let mut form = form_with_grant(grant);
            form.resource = Some("https://mcp.example.com".to_string());
            form.client_id = Some("client-1".to_string());
            form.id_token = Some("x".to_string());
            match TokenGrant::try_from(form) {
                Err(ApiError::Domain(Error::InvalidTarget { .. })) => {}
                other => panic!("{grant}: expected InvalidTarget, got {other:?}"),
            }
        }
    }

    #[test]
    fn exchange_grants_refuse_client_id_and_scope_as_cross_grant() {
        for grant in ["authorization_code", "id_token"] {
            for field in ["client_id", "scope"] {
                let mut form = form_with_grant(grant);
                form.provider = Some("google".to_string());
                match field {
                    "client_id" => form.client_id = Some("client-1".to_string()),
                    _ => form.scope = Some("openid".to_string()),
                }
                expect_cross_grant(form, field, grant);
            }
        }
    }

    #[test]
    fn unknown_or_empty_grant_type_is_unsupported_grant_type() {
        for grant_type in ["client_credentials", "password", ""] {
            match TokenGrant::try_from(form_with_grant(grant_type)) {
                Err(ApiError::UnsupportedGrantType) => {}
                other => panic!(
                    "grant_type {grant_type:?} must be unsupported_grant_type, got {other:?}"
                ),
            }
        }
    }

    #[test]
    fn missing_grant_type_is_invalid_request_naming_the_parameter() {
        let raw = RawTokenForm {
            grant_type: None,
            code: Some("abc".to_string()),
            redirect_uri: None,
            provider: Some("google".to_string()),
            refresh_token: None,
            id_token: None,
            provider_access_token: None,
            resource: None,
            client_id: None,
            scope: None,
            code_verifier: None,
        };
        match TokenForm::try_from(raw) {
            Err(ApiError::Domain(Error::InvalidRequest { reason })) => assert_eq!(
                reason, "missing required parameter: grant_type",
                "absent grant_type must classify as invalid_request, not 422 or unsupported"
            ),
            other => panic!("expected missing grant_type invalid_request, got {other:?}"),
        }
    }

    fn oauth_form() -> TokenForm {
        let mut form = form_with_grant("authorization_code");
        form.code = Some("code-1".to_string());
        form.code_verifier = Some("v".repeat(43));
        form.redirect_uri = Some("http://127.0.0.1:8765/callback".to_string());
        form.client_id = Some("claude-desktop".to_string());
        form.resource = Some("https://mcp.example.com".to_string());
        form
    }

    #[test]
    fn oauth21_authorization_code_parses_only_when_enabled_and_provider_absent() {
        assert_eq!(
            TokenGrant::parse(oauth_form(), true).expect("parses"),
            TokenGrant::OAuthAuthorizationCode {
                code: "code-1".to_string(),
                code_verifier: "v".repeat(43),
                redirect_uri: "http://127.0.0.1:8765/callback".to_string(),
                client_id: "claude-desktop".to_string(),
                resource: "https://mcp.example.com".to_string(),
            }
        );
        // Disabled: provider stays mandatory and the verifier is unrecognised.
        match TokenGrant::parse(oauth_form(), false) {
            Err(ApiError::Domain(Error::InvalidTarget { .. })) => {}
            other => panic!("disabled oauth form must fail as first-party, got {other:?}"),
        }
        let mut first_party = form_with_grant("authorization_code");
        first_party.provider = Some("google".to_string());
        first_party.code = Some("abc".to_string());
        first_party.redirect_uri = Some("https://app.example.com/cb".to_string());
        first_party.code_verifier = Some("v".repeat(43));
        assert!(matches!(
            TokenGrant::parse(first_party, false),
            Ok(TokenGrant::AuthorizationCode { .. })
        ));
    }

    #[test]
    fn oauth21_authorization_code_requires_and_rejects_its_closed_set() {
        for name in [
            "code",
            "code_verifier",
            "redirect_uri",
            "client_id",
            "resource",
        ] {
            let mut form = oauth_form();
            match name {
                "code" => form.code = None,
                "code_verifier" => form.code_verifier = None,
                "redirect_uri" => form.redirect_uri = None,
                "client_id" => form.client_id = None,
                _ => form.resource = None,
            }
            match TokenGrant::parse(form, true) {
                Err(ApiError::Domain(Error::InvalidRequest { reason })) => {
                    assert_eq!(reason, format!("missing required parameter: {name}"))
                }
                other => panic!("missing {name}: got {other:?}"),
            }
        }
        for name in [
            "id_token",
            "refresh_token",
            "provider_access_token",
            "scope",
        ] {
            let mut form = oauth_form();
            match name {
                "id_token" => form.id_token = Some("x".to_string()),
                "refresh_token" => form.refresh_token = Some("x".to_string()),
                "provider_access_token" => form.provider_access_token = Some("x".to_string()),
                _ => form.scope = Some("mcp:read".to_string()),
            }
            match TokenGrant::parse(form, true) {
                Err(ApiError::Domain(Error::InvalidRequest { reason })) => assert_eq!(
                    reason,
                    format!("{name} is not a parameter of the authorization_code grant")
                ),
                other => panic!("cross-grant {name}: got {other:?}"),
            }
        }
    }

    #[test]
    fn enabled_rejects_code_verifier_on_every_other_grant() {
        let mut first_party = form_with_grant("authorization_code");
        first_party.provider = Some("google".to_string());
        first_party.code_verifier = Some("v".repeat(43));
        expect_cross_grant_enabled(first_party, "code_verifier", "authorization_code");

        let mut id_token = form_with_grant("id_token");
        id_token.provider = Some("google".to_string());
        id_token.id_token = Some("x".to_string());
        id_token.code_verifier = Some("v".repeat(43));
        expect_cross_grant_enabled(id_token, "code_verifier", "id_token");

        let mut refresh = form_with_grant("refresh_token");
        refresh.refresh_token = Some("rt".to_string());
        refresh.code_verifier = Some("v".repeat(43));
        expect_cross_grant_enabled(refresh, "code_verifier", "refresh_token");

        // First-party mode still refuses a resource as invalid_target first.
        let mut first_party = form_with_grant("authorization_code");
        first_party.provider = Some("google".to_string());
        first_party.resource = Some("https://mcp.example.com".to_string());
        assert!(matches!(
            TokenGrant::parse(first_party, true),
            Err(ApiError::Domain(Error::InvalidTarget { .. }))
        ));
    }

    fn expect_cross_grant_enabled(form: TokenForm, name: &str, grant: &str) {
        match TokenGrant::parse(form, true) {
            Err(ApiError::Domain(Error::InvalidRequest { reason })) => assert_eq!(
                reason,
                format!("{name} is not a parameter of the {grant} grant")
            ),
            other => panic!("expected cross-grant {name}/{grant}, got {other:?}"),
        }
    }
}
