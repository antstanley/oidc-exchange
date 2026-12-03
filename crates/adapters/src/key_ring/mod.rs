//! The signing key plus verify-only public keys, published as one set.
//!
//! Rotating a signing key needs an overlap: verifiers must know the next key
//! before it signs, and must keep accepting the previous one until its last
//! token expires. [`KeyRing`] wraps whichever adapter signs and adds keys that
//! can only verify. They are loaded from public-key files, so a retired private
//! key never has to stay on the host and KMS is not consulted for it.

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::pkcs8::DecodePublicKey as _;
use oidc_exchange_core::config::SigningAlgorithm;
use oidc_exchange_core::error::{Error, Result};
use oidc_exchange_core::ports::KeyManager;
use p384::pkcs8::der::Document;

use crate::kms::{parse_spki_to_jwk, verify_locally};

/// Upper bound, in bytes, on a public-key PEM file. An RSA-4096 key is under
/// 1 KiB; anything larger is not a public key.
pub const MAX_PUBLIC_KEY_PEM_BYTES: u64 = 16 * 1024;

/// Smallest RSA modulus, in bytes, accepted for a published key (2048 bits).
/// The admin UI refuses a whole JWKS that contains a weaker one.
const MIN_RSA_MODULUS_BYTES: usize = 256;

/// PEM label of a SubjectPublicKeyInfo document (RFC 7468 §13).
const PUBLIC_KEY_PEM_LABEL: &str = "PUBLIC KEY";

/// A public key that is published and accepted for verification but never signs.
#[derive(Debug)]
pub struct VerifyOnlyKey {
    kid: String,
    algorithm: SigningAlgorithm,
    spki_der: Vec<u8>,
    jwk: serde_json::Value,
}

impl VerifyOnlyKey {
    /// Load a key from an SPKI PEM file.
    pub fn from_file(path: &str, algorithm: SigningAlgorithm, kid: &str) -> Result<Self> {
        use std::io::Read as _;

        let read_error = |e: std::io::Error| Error::KeyError {
            detail: format!("failed to read public key file {path}: {e}"),
        };
        let mut pem = String::new();
        std::fs::File::open(path)
            .map_err(read_error)?
            .take(MAX_PUBLIC_KEY_PEM_BYTES + 1)
            .read_to_string(&mut pem)
            .map_err(read_error)?;
        if pem.len() as u64 > MAX_PUBLIC_KEY_PEM_BYTES {
            return Err(Error::KeyError {
                detail: format!("public key file {path} exceeds {MAX_PUBLIC_KEY_PEM_BYTES} bytes"),
            });
        }
        Self::from_pem(&pem, algorithm, kid).map_err(|e| match e {
            Error::KeyError { detail } => Error::KeyError {
                detail: format!("public key file {path}: {detail}"),
            },
            other => other,
        })
    }

    /// Parse an SPKI PEM document and check that it holds a key `algorithm` can
    /// use, so a mismatch fails at startup rather than on the first token.
    pub fn from_pem(pem: &str, algorithm: SigningAlgorithm, kid: &str) -> Result<Self> {
        assert!(!kid.is_empty(), "a published key must have a kid");

        let (label, document) = Document::from_pem(pem).map_err(|e| Error::KeyError {
            detail: format!("failed to parse public key PEM: {e}"),
        })?;
        if label != PUBLIC_KEY_PEM_LABEL {
            return Err(Error::KeyError {
                detail: format!("expected a {PUBLIC_KEY_PEM_LABEL:?} PEM block, got {label:?}"),
            });
        }
        let spki_der = document.as_bytes().to_vec();

        // Parsing the key is the first thing verification does, so an empty
        // signature yields Ok(false) for a usable key and Err for any other.
        let verified = verify_spki(&spki_der, algorithm, &[], &[])?;
        assert!(!verified, "an empty signature must never verify");

        let jwk = public_jwk(&spki_der, algorithm, kid)?;
        Ok(Self {
            kid: kid.to_owned(),
            algorithm,
            spki_der,
            jwk,
        })
    }
}

fn parse_ed25519(spki_der: &[u8]) -> Result<ed25519_dalek::VerifyingKey> {
    ed25519_dalek::VerifyingKey::from_public_key_der(spki_der).map_err(|e| Error::KeyError {
        detail: format!("failed to parse Ed25519 public key for EdDSA: {e}"),
    })
}

/// Verify a JWS-form signature against an SPKI public key. An unusable key is an
/// error; a malformed or wrong signature is `Ok(false)`.
fn verify_spki(
    spki_der: &[u8],
    algorithm: SigningAlgorithm,
    payload: &[u8],
    signature: &[u8],
) -> Result<bool> {
    if algorithm != SigningAlgorithm::EdDSA {
        return verify_locally(spki_der, algorithm.as_str(), payload, signature);
    }
    use ed25519_dalek::Verifier as _;
    let key = parse_ed25519(spki_der)?;
    let Ok(signature) = ed25519_dalek::Signature::from_slice(signature) else {
        return Ok(false);
    };
    Ok(key.verify(payload, &signature).is_ok())
}

fn public_jwk(
    spki_der: &[u8],
    algorithm: SigningAlgorithm,
    kid: &str,
) -> Result<serde_json::Value> {
    if algorithm == SigningAlgorithm::EdDSA {
        return Ok(serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": algorithm.as_str(),
            "use": "sig",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(parse_ed25519(spki_der)?.to_bytes()),
        }));
    }

    let jwk = parse_spki_to_jwk(spki_der, algorithm.as_str(), kid)?;
    if let Some(modulus) = jwk.get("n").and_then(serde_json::Value::as_str) {
        let modulus_bytes = URL_SAFE_NO_PAD
            .decode(modulus)
            .map_err(|e| Error::KeyError {
                detail: format!("RSA modulus is not base64url: {e}"),
            })?
            .len();
        if modulus_bytes < MIN_RSA_MODULUS_BYTES {
            return Err(Error::KeyError {
                detail: format!(
                    "RSA public key must be at least {} bits, got about {}",
                    MIN_RSA_MODULUS_BYTES * 8,
                    modulus_bytes * 8
                ),
            });
        }
    }
    Ok(jwk)
}

/// A signing [`KeyManager`] together with verify-only keys.
pub struct KeyRing {
    signer: Box<dyn KeyManager>,
    verify_only: Vec<VerifyOnlyKey>,
}

impl KeyRing {
    /// Combine a signer with verify-only keys. Every published `kid` must be
    /// distinct: it is how a verifier chooses a key.
    pub fn new(signer: Box<dyn KeyManager>, verify_only: Vec<VerifyOnlyKey>) -> Result<Self> {
        let mut kids = std::collections::HashSet::from([signer.key_id()]);
        for key in &verify_only {
            if !kids.insert(&key.kid) {
                return Err(Error::KeyError {
                    detail: format!("two published keys share the kid {:?}", key.kid),
                });
            }
        }
        Ok(Self {
            signer,
            verify_only,
        })
    }

    fn find(&self, kid: &str, algorithm: &str) -> Option<&VerifyOnlyKey> {
        self.verify_only
            .iter()
            .find(|key| key.kid == kid && key.algorithm.as_str() == algorithm)
    }
}

#[async_trait]
impl KeyManager for KeyRing {
    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>> {
        self.signer.sign(payload).await
    }

    async fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool> {
        self.signer.verify(payload, signature).await
    }

    async fn public_jwk(&self) -> Result<serde_json::Value> {
        self.signer.public_jwk().await
    }

    fn algorithm(&self) -> &str {
        self.signer.algorithm()
    }

    fn key_id(&self) -> &str {
        self.signer.key_id()
    }

    async fn public_jwks(&self) -> Result<Vec<serde_json::Value>> {
        let mut jwks = vec![self.signer.public_jwk().await?];
        jwks.extend(self.verify_only.iter().map(|key| key.jwk.clone()));
        Ok(jwks)
    }

    fn published_algorithms(&self) -> Vec<&str> {
        let mut algorithms = vec![self.signer.algorithm()];
        for key in &self.verify_only {
            let algorithm = key.algorithm.as_str();
            if !algorithms.contains(&algorithm) {
                algorithms.push(algorithm);
            }
        }
        algorithms
    }

    fn publishes(&self, kid: &str, algorithm: &str) -> bool {
        self.signer.publishes(kid, algorithm) || self.find(kid, algorithm).is_some()
    }

    async fn verify_with(
        &self,
        kid: &str,
        algorithm: &str,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<bool> {
        match self.find(kid, algorithm) {
            Some(key) => verify_spki(&key.spki_der, key.algorithm, payload, signature),
            None => {
                self.signer
                    .verify_with(kid, algorithm, payload, signature)
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_keys::LocalKeyManager;
    use ed25519_dalek::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
    use p384::elliptic_curve::Generate as _;
    use p384::pkcs8::LineEnding;

    /// A local signer and the matching public-key PEM, for each local algorithm.
    fn key_pair(algorithm: SigningAlgorithm, kid: &str) -> (LocalKeyManager, String) {
        let (private, public) = if algorithm == SigningAlgorithm::EdDSA {
            let key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            (
                key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
                key.verifying_key()
                    .to_public_key_pem(LineEnding::LF)
                    .unwrap(),
            )
        } else {
            let key = p384::ecdsa::SigningKey::generate();
            (
                key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
                key.verifying_key()
                    .to_public_key_pem(LineEnding::LF)
                    .unwrap(),
            )
        };
        let signer =
            LocalKeyManager::from_pem(private.as_bytes(), algorithm.as_str(), kid).unwrap();
        (signer, public)
    }

    /// The state midway through a rotation: ES384 signs, EdDSA is being retired.
    fn rotated() -> (KeyRing, LocalKeyManager) {
        let (old, old_public) = key_pair(SigningAlgorithm::EdDSA, "old");
        let (new, _) = key_pair(SigningAlgorithm::ES384, "new");
        let retired = VerifyOnlyKey::from_pem(&old_public, SigningAlgorithm::EdDSA, "old").unwrap();
        (KeyRing::new(Box::new(new), vec![retired]).unwrap(), old)
    }

    #[tokio::test]
    async fn publishes_the_signing_key_first_and_every_algorithm() {
        let (ring, old) = rotated();
        let jwks = ring.public_jwks().await.unwrap();
        assert_eq!(jwks.len(), 2);
        assert_eq!(jwks[0]["kid"], "new");
        // The verify-only JWK is identical to the one the key published while it signed.
        assert_eq!(jwks[1], old.public_jwk().await.unwrap());
        assert_eq!(ring.published_algorithms(), ["ES384", "EdDSA"]);
    }

    #[tokio::test]
    async fn verifies_with_either_key_but_signs_only_with_the_signer() {
        let (ring, old) = rotated();
        let old_signature = old.sign(b"token").await.unwrap();
        let new_signature = ring.sign(b"token").await.unwrap();

        let verify = |kid, alg, sig| ring.verify_with(kid, alg, b"token", sig);
        assert!(verify("old", "EdDSA", &old_signature).await.unwrap());
        assert!(verify("new", "ES384", &new_signature).await.unwrap());
        assert!(!verify("old", "EdDSA", &new_signature[..64]).await.unwrap());
        assert!(!ring
            .verify_with("old", "EdDSA", b"tampered", &old_signature)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn a_key_is_never_used_with_another_keys_algorithm() {
        let (ring, old) = rotated();
        let signature = old.sign(b"token").await.unwrap();
        for (kid, alg) in [("old", "ES384"), ("new", "EdDSA"), ("gone", "EdDSA")] {
            assert!(!ring.publishes(kid, alg), "{kid}/{alg}");
            let verified = ring.verify_with(kid, alg, b"token", &signature).await;
            assert!(!verified.unwrap(), "{kid}/{alg}");
        }
    }

    #[test]
    fn refuses_private_keys_mismatched_algorithms_and_shared_kids() {
        let (signer, public) = key_pair(SigningAlgorithm::ES384, "k");
        let private = p384::ecdsa::SigningKey::generate()
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap();
        let err = VerifyOnlyKey::from_pem(&private, SigningAlgorithm::ES384, "p").unwrap_err();
        assert!(err.to_string().contains("PRIVATE KEY"), "{err}");

        for wrong in [
            SigningAlgorithm::EdDSA,
            SigningAlgorithm::ES256,
            SigningAlgorithm::ES512,
            SigningAlgorithm::PS256,
        ] {
            assert!(
                VerifyOnlyKey::from_pem(&public, wrong, "w").is_err(),
                "{wrong:?}"
            );
        }

        let same_kid = VerifyOnlyKey::from_pem(&public, SigningAlgorithm::ES384, "k").unwrap();
        assert!(KeyRing::new(Box::new(signer), vec![same_kid]).is_err());
    }

    #[test]
    fn refuses_an_oversized_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            vec![b'a'; MAX_PUBLIC_KEY_PEM_BYTES as usize + 1],
        )
        .unwrap();
        let path = file.path().to_str().unwrap();
        let err = VerifyOnlyKey::from_file(path, SigningAlgorithm::ES384, "k").unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
    }
}
