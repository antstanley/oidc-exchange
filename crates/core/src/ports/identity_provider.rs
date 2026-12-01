use async_trait::async_trait;

use crate::domain::{IdentityClaims, ProviderTokens};
use crate::error::Result;

#[async_trait]
pub trait IdentityProvider: Send + Sync {
    /// Exchange an authorization code for provider tokens
    async fn exchange_code(&self, code: &str, redirect_uri: &str) -> Result<ProviderTokens>;

    /// Validate an ID token and return verified claims
    async fn validate_id_token(&self, id_token: &str) -> Result<IdentityClaims>;

    /// Revoke a token at the provider (if supported)
    async fn revoke_token(&self, token: &str) -> Result<()>;

    /// Build the upstream authorization redirect URL for the OAuth 2.1
    /// Authorization Server's browser leg: the provider's
    /// `authorization_endpoint` with `response_type=code`, `client_id`,
    /// `redirect_uri`, the configured `scopes`, `state`, `nonce`, and any
    /// provider `additional_params` (existing query parameters on the
    /// endpoint preserved, every value percent-encoded).
    ///
    /// `state` and `nonce` are credentials (`<tx_id>.<secret>` and the raw
    /// upstream nonce): never log them or the returned URL.
    ///
    /// Returns `Error::ConfigError` for providers that cannot serve a browser
    /// `GET /callback` redirect (Apple, which requires
    /// `response_mode=form_post` for email/name scopes) and for a provider
    /// whose `authorization_endpoint` was neither configured nor discovered.
    fn authorization_url(&self, redirect_uri: &str, state: &str, nonce: &str) -> Result<String>;

    /// Provider identifier (e.g., "google", "apple", "atproto")
    fn provider_id(&self) -> &str;

    /// The audience this provider pins ID tokens to — the `client_id` from its
    /// configuration. Core reads it for the `azp` binding check so the check
    /// never has to reach into `[providers.<name>]` config itself.
    fn client_id(&self) -> &str;
}
