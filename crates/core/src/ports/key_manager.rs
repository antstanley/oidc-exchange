use async_trait::async_trait;

use crate::error::Result;

/// The key that signs access tokens, and the set of keys the service publishes.
///
/// The required methods concern the signing key. The provided methods concern
/// every published key and, by default, describe the signing key alone; an
/// adapter that publishes verify-only keys overrides all four together.
#[async_trait]
pub trait KeyManager: Send + Sync {
    /// Sign a byte payload, return the signature
    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>>;

    /// Verify a signature against a payload with the signing key. Returns
    /// Ok(true) if valid, Ok(false) if invalid, Err on infrastructure failure.
    async fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool>;

    /// Return the signing key's public half in JWK format
    async fn public_jwk(&self) -> Result<serde_json::Value>;

    /// Signing algorithm identifier (e.g., "EdDSA", "ES384")
    fn algorithm(&self) -> &str;

    /// Key ID for the JWT kid header
    fn key_id(&self) -> &str;

    /// Every published key in JWK format, signing key first (the JWKS endpoint).
    async fn public_jwks(&self) -> Result<Vec<serde_json::Value>> {
        Ok(vec![self.public_jwk().await?])
    }

    /// The distinct algorithms of the published keys, signing algorithm first.
    fn published_algorithms(&self) -> Vec<&str> {
        vec![self.algorithm()]
    }

    /// Whether a key is published under exactly this `kid` and algorithm. The
    /// pair is matched together so a token can select a key but never the
    /// algorithm that key is used with.
    fn publishes(&self, kid: &str, algorithm: &str) -> bool {
        kid == self.key_id() && algorithm == self.algorithm()
    }

    /// Verify with the published key named by `kid` and `algorithm`. Returns
    /// Ok(false) when no such key is published.
    async fn verify_with(
        &self,
        kid: &str,
        algorithm: &str,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<bool> {
        if !self.publishes(kid, algorithm) {
            return Ok(false);
        }
        self.verify(payload, signature).await
    }
}
