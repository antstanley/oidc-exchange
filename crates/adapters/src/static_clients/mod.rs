//! `ClientResolver` over the statically configured `[oauth21.clients.*]`
//! entries.

use std::collections::HashMap;

use async_trait::async_trait;
use oidc_exchange_core::config::OAuth21Config;
use oidc_exchange_core::domain::ResolvedClient;
use oidc_exchange_core::error::Result;
use oidc_exchange_core::ports::ClientResolver;

/// Resolves OAuth 2.1 clients from the startup-validated `[oauth21.clients.*]`
/// configuration in O(1), keyed by exact (byte-for-byte, case-sensitive)
/// `client_id`.
///
/// The map is built once at construction and never changes; this resolver
/// never errors — an unknown `client_id` is `Ok(None)`.
#[derive(Debug, Clone, Default)]
pub struct StaticClientResolver {
    clients: HashMap<String, ResolvedClient>,
}

impl StaticClientResolver {
    /// Build the lookup map from `config.clients` via
    /// [`oidc_exchange_core::config::OAuth21ClientConfig::to_resolved_client`].
    ///
    /// Config validation guarantees distinct `client_id`s whenever
    /// `oauth21.enabled`; should a disabled-but-populated config ever reach
    /// here with a repeat, the first entry in `[oauth21.clients.<name>]` name
    /// order wins, matching [`OAuth21Config::find_client_by_id`].
    pub fn new(config: &OAuth21Config) -> Self {
        let mut clients = HashMap::with_capacity(config.clients.len());
        for client in config.clients.values() {
            clients
                .entry(client.client_id.clone())
                .or_insert_with(|| client.to_resolved_client());
        }
        Self { clients }
    }

    /// Number of distinct registered clients.
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    /// `true` when no static client is registered.
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }
}

#[async_trait]
impl ClientResolver for StaticClientResolver {
    async fn resolve(&self, client_id: &str) -> Result<Option<ResolvedClient>> {
        Ok(self.clients.get(client_id).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oidc_exchange_core::config::{HttpsUrl, OAuth21ClientConfig};
    use oidc_exchange_core::domain::TokenEndpointAuthMethod;

    fn client(client_id: &str, name: &str) -> OAuth21ClientConfig {
        OAuth21ClientConfig {
            client_id: client_id.to_string(),
            client_name: name.to_string(),
            client_uri: Some(HttpsUrl::parse("https://client.example").expect("https url")),
            logo_uri: None,
            redirect_uris: vec!["https://client.example/cb".to_string()],
            token_endpoint_auth_method: TokenEndpointAuthMethod::None,
        }
    }

    fn config_with(clients: &[(&str, OAuth21ClientConfig)]) -> OAuth21Config {
        let mut config = OAuth21Config::default();
        for (name, c) in clients {
            config.clients.insert((*name).to_string(), c.clone());
        }
        config
    }

    #[tokio::test]
    async fn resolves_configured_client_to_its_resolved_form() {
        let mcp = client("mcp-inspector", "MCP Inspector");
        let resolver = StaticClientResolver::new(&config_with(&[("inspector", mcp.clone())]));

        let resolved = resolver
            .resolve("mcp-inspector")
            .await
            .expect("static resolver never errors")
            .expect("configured client resolves");
        assert_eq!(resolved, mcp.to_resolved_client());
        assert_eq!(resolver.len(), 1);
    }

    #[tokio::test]
    async fn unknown_client_id_is_ok_none() {
        let resolver = StaticClientResolver::new(&config_with(&[("a", client("client-a", "A"))]));
        assert_eq!(
            resolver.resolve("client-b").await.expect("never errors"),
            None
        );
        assert_eq!(resolver.resolve("").await.expect("never errors"), None);
    }

    #[tokio::test]
    async fn lookup_is_by_client_id_not_by_config_entry_name() {
        let resolver =
            StaticClientResolver::new(&config_with(&[("entry-name", client("real-id", "R"))]));
        assert_eq!(
            resolver.resolve("entry-name").await.expect("never errors"),
            None
        );
        assert!(resolver
            .resolve("real-id")
            .await
            .expect("never errors")
            .is_some());
    }

    #[tokio::test]
    async fn lookup_is_exact_byte_for_byte() {
        let resolver = StaticClientResolver::new(&config_with(&[("a", client("Client-A", "A"))]));
        for near_miss in [
            "client-a",
            "CLIENT-A",
            "Client-A ",
            " Client-A",
            "Client-A/",
        ] {
            assert_eq!(
                resolver.resolve(near_miss).await.expect("never errors"),
                None,
                "near-miss {near_miss:?} must not resolve"
            );
        }
        assert!(resolver
            .resolve("Client-A")
            .await
            .expect("never errors")
            .is_some());
    }

    #[tokio::test]
    async fn empty_config_resolves_nothing() {
        let resolver = StaticClientResolver::new(&OAuth21Config::default());
        assert!(resolver.is_empty());
        assert_eq!(
            resolver.resolve("anything").await.expect("never errors"),
            None
        );
    }

    #[tokio::test]
    async fn duplicate_client_id_agrees_with_find_client_by_id() {
        let config = config_with(&[
            ("b-second", client("dup", "Second")),
            ("a-first", client("dup", "First")),
        ]);
        let resolver = StaticClientResolver::new(&config);
        let resolved = resolver
            .resolve("dup")
            .await
            .expect("never errors")
            .expect("resolves");
        let expected = config
            .find_client_by_id("dup")
            .expect("config lookup finds it")
            .to_resolved_client();
        assert_eq!(resolved, expected);
        assert_eq!(resolved.client_name, "First");
        assert_eq!(resolver.len(), 1);
    }
}
