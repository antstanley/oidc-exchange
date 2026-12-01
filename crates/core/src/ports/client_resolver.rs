use async_trait::async_trait;

use crate::domain::ResolvedClient;
use crate::error::Result;

/// The eighth port: resolves an OAuth 2.1 `client_id` to its verified client
/// metadata for `GET /authorize`.
///
/// - `Ok(Some(client))` — a registered or verified client.
/// - `Ok(None)` — an unknown `client_id` (`oauth_authorize` answers
///   `Error::InvalidClient`, never redirecting).
/// - `Err(_)` — reserved for dynamic resolvers whose remote metadata is
///   malformed, refused, or unreachable. The port does not enumerate the
///   error variants: each dynamic resolver owns its own typed variant (change
///   #83's CIMD resolver adds `Error::CimdRejected`). `oauth_authorize`
///   treats every resolver error as a non-redirecting failure.
///
/// The static resolver (`[oauth21.clients.*]`, O(1) over a startup-validated
/// map) never errors; the noop resolver always returns `Ok(None)` and is
/// wired when `oauth21.enabled = false` or `server.role = "admin"`.
/// `POST /token` never consults this port: the code's bound `client_id` and
/// `redirect_uri` are authoritative there.
#[async_trait]
pub trait ClientResolver: Send + Sync {
    async fn resolve(&self, client_id: &str) -> Result<Option<ResolvedClient>>;
}
