use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use oidc_exchange_core::error::{Error, Result};
use oidc_exchange_core::ports::KeyManager;

/// Byte length of a P-384 field element, the width of a JWK `x` or `y`.
const P384_COORD_LEN: usize = 48;

/// Raw `r || s` byte length of a JWS ES384 signature (RFC 7518 §3.4).
const ES384_SIGNATURE_LEN: usize = 2 * P384_COORD_LEN;

/// The private key a [`LocalKeyManager`] signs with. The variant, not the
/// operator's configured string, determines the published algorithm.
#[derive(Debug)]
enum LocalSigningKey {
    Ed25519(ed25519_dalek::SigningKey),
    P384(p384::ecdsa::SigningKey),
}

impl LocalSigningKey {
    fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "EdDSA",
            Self::P384(_) => "ES384",
        }
    }
}

#[derive(Debug)]
pub struct LocalKeyManager {
    signing_key: LocalSigningKey,
    kid: String,
}

impl LocalKeyManager {
    /// Create a `LocalKeyManager` from PEM-encoded PKCS#8 private key bytes: a
    /// P-384 key for `ES384`, an Ed25519 key for `EdDSA`. Key material of the
    /// other type is an error, never a silent change of algorithm.
    pub fn from_pem(pem_contents: &[u8], algorithm: &str, kid: &str) -> Result<Self> {
        let pem_str = std::str::from_utf8(pem_contents).map_err(|e| Error::KeyError {
            detail: format!("invalid UTF-8 in PEM data: {e}"),
        })?;

        let signing_key = match algorithm {
            "EdDSA" => ed25519_dalek::SigningKey::from_pkcs8_pem(pem_str)
                .map(LocalSigningKey::Ed25519)
                .map_err(|e| Error::KeyError {
                    detail: format!("failed to parse Ed25519 PKCS#8 PEM for EdDSA: {e}"),
                })?,
            "ES384" => p384::ecdsa::SigningKey::from_pkcs8_pem(pem_str)
                .map(LocalSigningKey::P384)
                .map_err(|e| Error::KeyError {
                    detail: format!("failed to parse P-384 PKCS#8 PEM for ES384: {e}"),
                })?,
            other => {
                return Err(Error::KeyError {
                    detail: format!(
                        "local keys require signing algorithm \"ES384\" or \"EdDSA\", got {other:?}"
                    ),
                });
            }
        };
        assert_eq!(
            signing_key.algorithm(),
            algorithm,
            "the parsed key type must match the declared algorithm"
        );

        Ok(Self {
            signing_key,
            kid: kid.to_owned(),
        })
    }

    /// Create a `LocalKeyManager` by reading a PEM file from disk.
    pub fn from_file(path: &str, algorithm: &str, kid: &str) -> Result<Self> {
        let contents = std::fs::read(path).map_err(|e| Error::KeyError {
            detail: format!("failed to read key file {path}: {e}"),
        })?;
        Self::from_pem(&contents, algorithm, kid)
    }
}

#[async_trait]
impl KeyManager for LocalKeyManager {
    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>> {
        match &self.signing_key {
            LocalSigningKey::Ed25519(key) => {
                use ed25519_dalek::Signer;
                Ok(key.sign(payload).to_bytes().to_vec())
            }
            LocalSigningKey::P384(key) => {
                use p384::ecdsa::signature::Signer;
                let signature: p384::ecdsa::Signature = key.sign(payload);
                let raw = signature.to_bytes().to_vec();
                assert_eq!(
                    raw.len(),
                    ES384_SIGNATURE_LEN,
                    "an ES384 signature must be the fixed raw r||s width"
                );
                Ok(raw)
            }
        }
    }

    async fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool> {
        match &self.signing_key {
            LocalSigningKey::Ed25519(key) => {
                use ed25519_dalek::{Signature, Verifier};
                // A signature of the wrong length does not verify; it says
                // nothing about the key.
                let Ok(sig) = Signature::from_slice(signature) else {
                    return Ok(false);
                };
                Ok(key.verifying_key().verify(payload, &sig).is_ok())
            }
            LocalSigningKey::P384(key) => {
                use p384::ecdsa::signature::Verifier;
                let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) else {
                    return Ok(false);
                };
                Ok(key.verifying_key().verify(payload, &sig).is_ok())
            }
        }
    }

    async fn public_jwk(&self) -> Result<serde_json::Value> {
        match &self.signing_key {
            LocalSigningKey::Ed25519(key) => Ok(serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": self.algorithm(),
                "use": "sig",
                "kid": self.kid,
                "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            })),
            LocalSigningKey::P384(key) => {
                // Uncompressed SEC1 point: 0x04 || x || y.
                let point = key.verifying_key().to_sec1_point(false);
                let bytes = point.as_bytes();
                assert_eq!(
                    bytes.len(),
                    1 + 2 * P384_COORD_LEN,
                    "an uncompressed P-384 point must be 97 bytes"
                );
                let (x, y) = bytes[1..].split_at(P384_COORD_LEN);
                Ok(serde_json::json!({
                    "kty": "EC",
                    "crv": "P-384",
                    "alg": self.algorithm(),
                    "use": "sig",
                    "kid": self.kid,
                    "x": URL_SAFE_NO_PAD.encode(x),
                    "y": URL_SAFE_NO_PAD.encode(y),
                }))
            }
        }
    }

    fn algorithm(&self) -> &str {
        self.signing_key.algorithm()
    }

    fn key_id(&self) -> &str {
        &self.kid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
    use p384::elliptic_curve::Generate as _;
    use std::io::Write;

    #[tokio::test]
    async fn test_local_key_manager_sign_and_verify() {
        // 1. Generate an Ed25519 keypair
        let signing_key = SigningKey::generate(&mut rand::rng());

        // 2. Write the private key as PEM to a temp file
        let pem_doc = signing_key
            .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
            .expect("failed to encode signing key as PKCS#8 PEM");

        let mut tmp = tempfile::NamedTempFile::new().expect("failed to create temp file");
        tmp.write_all(pem_doc.as_bytes())
            .expect("failed to write PEM to temp file");
        tmp.flush().expect("failed to flush temp file");

        // 3. Create a LocalKeyManager from the PEM file
        let manager =
            LocalKeyManager::from_file(tmp.path().to_str().unwrap(), "EdDSA", "my-test-key-42")
                .expect("failed to create LocalKeyManager from PEM file");

        // 4. Sign a payload
        let payload = b"hello, this is a test payload";
        let sig_bytes = manager.sign(payload).await.expect("signing should succeed");
        assert_eq!(sig_bytes.len(), 64, "Ed25519 signature should be 64 bytes");

        // 5. Verify the signature using the public key from public_jwk()
        let jwk = manager
            .public_jwk()
            .await
            .expect("public_jwk should succeed");

        let x_b64 = jwk["x"].as_str().expect("JWK should have 'x' field");
        let pub_key_bytes = URL_SAFE_NO_PAD
            .decode(x_b64)
            .expect("base64url decode should succeed");
        assert_eq!(
            pub_key_bytes.len(),
            32,
            "Ed25519 public key should be 32 bytes"
        );

        let pub_key_array: [u8; 32] = pub_key_bytes.try_into().unwrap();
        let verifying_key = VerifyingKey::from_bytes(&pub_key_array)
            .expect("should construct VerifyingKey from bytes");

        let sig_array: [u8; 64] = sig_bytes.try_into().unwrap();
        let signature = Signature::from_bytes(&sig_array);

        verifying_key
            .verify(payload, &signature)
            .expect("signature verification should succeed");

        // 6. Assert algorithm() and key_id()
        assert_eq!(manager.algorithm(), "EdDSA");
        assert_eq!(manager.key_id(), "my-test-key-42");

        // Also verify JWK structure
        assert_eq!(jwk["kty"], "OKP");
        assert_eq!(jwk["crv"], "Ed25519");
        assert_eq!(jwk["alg"], "EdDSA");
        assert_eq!(jwk["use"], "sig");
        assert_eq!(jwk["kid"], "my-test-key-42");
    }

    #[test]
    fn test_from_pem_rejects_algorithm_mismatching_ed25519_key_material() {
        let signing_key = SigningKey::generate(&mut rand::rng());
        let pem_doc = signing_key
            .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
            .expect("failed to encode signing key as PKCS#8 PEM");

        let err = LocalKeyManager::from_pem(pem_doc.as_bytes(), "ES256", "kid")
            .expect_err("Ed25519 key must reject an ES256 label");
        let Error::KeyError { detail } = err else {
            unreachable!("expected KeyError");
        };
        assert!(detail.contains("EdDSA"), "unexpected detail: {detail}");
    }

    #[test]
    fn test_from_pem_invalid_data() {
        let result = LocalKeyManager::from_pem(b"not valid pem data", "EdDSA", "kid");
        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            Error::KeyError { detail } => {
                assert!(
                    detail.contains("failed to parse"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected KeyError, got: {other:?}"),
        }
    }

    #[test]
    fn test_from_pem_invalid_utf8() {
        let result = LocalKeyManager::from_pem(&[0xFF, 0xFE], "EdDSA", "kid");
        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            Error::KeyError { detail } => {
                assert!(
                    detail.contains("invalid UTF-8"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected KeyError, got: {other:?}"),
        }
    }

    #[test]
    fn test_from_file_nonexistent() {
        let result = LocalKeyManager::from_file("/nonexistent/path.pem", "EdDSA", "kid");
        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            Error::KeyError { detail } => {
                assert!(
                    detail.contains("failed to read"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected KeyError, got: {other:?}"),
        }
    }

    fn p384_pem() -> String {
        p384::ecdsa::SigningKey::generate()
            .to_pkcs8_pem(p384::pkcs8::LineEnding::LF)
            .expect("P-384 key encodes as PKCS#8 PEM")
            .to_string()
    }

    /// The published JWK alone, read by an independent JOSE implementation, must
    /// verify a signature this manager produced.
    #[tokio::test]
    async fn es384_signature_verifies_against_the_published_jwk() {
        let manager = LocalKeyManager::from_pem(p384_pem().as_bytes(), "ES384", "p384-1")
            .expect("P-384 key loads");
        assert_eq!(manager.algorithm(), "ES384");

        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384","typ":"at+jwt","kid":"p384-1"}"#);
        let claims = URL_SAFE_NO_PAD.encode(br#"{"sub":"usr_1"}"#);
        let signing_input = format!("{header}.{claims}");
        let signature = manager.sign(signing_input.as_bytes()).await.unwrap();
        assert_eq!(signature.len(), ES384_SIGNATURE_LEN);

        let jwk: jsonwebtoken::jwk::Jwk =
            serde_json::from_value(manager.public_jwk().await.unwrap()).expect("valid JWK");
        let key = jsonwebtoken::DecodingKey::from_jwk(&jwk).expect("usable JWK");
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES384);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&signature));
        jsonwebtoken::decode::<serde_json::Value>(&token, &key, &validation)
            .expect("an independent verifier accepts the token");
    }

    #[tokio::test]
    async fn es384_verify_rejects_tampering_and_malformed_signatures() {
        let manager = LocalKeyManager::from_pem(p384_pem().as_bytes(), "ES384", "k").unwrap();
        let signature = manager.sign(b"payload").await.unwrap();
        assert!(manager.verify(b"payload", &signature).await.unwrap());
        assert!(!manager.verify(b"tampered", &signature).await.unwrap());
        assert!(!manager.verify(b"payload", &signature[1..]).await.unwrap());
        assert!(!manager.verify(b"payload", &[]).await.unwrap());
    }

    /// A signature of the wrong length is a signature that does not verify,
    /// not a key error, as for ES384.
    #[tokio::test]
    async fn ed25519_verify_rejects_tampering_and_malformed_signatures() {
        let pem = SigningKey::generate(&mut rand::rng())
            .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
            .unwrap();
        let manager = LocalKeyManager::from_pem(pem.as_bytes(), "EdDSA", "k").unwrap();
        let signature = manager.sign(b"payload").await.unwrap();
        assert!(manager.verify(b"payload", &signature).await.unwrap());
        assert!(!manager.verify(b"tampered", &signature).await.unwrap());
        for malformed in [&signature[1..], &[][..], &[0u8; 65][..]] {
            let verified = manager.verify(b"payload", malformed).await;
            assert!(matches!(verified, Ok(false)), "{verified:?}");
        }
    }

    #[test]
    fn declared_algorithm_must_match_the_key_type() {
        let ed25519_pem = SigningKey::generate(&mut rand::rng())
            .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
            .unwrap();
        for (pem, algorithm) in [(p384_pem(), "EdDSA"), (ed25519_pem.to_string(), "ES384")] {
            let err = LocalKeyManager::from_pem(pem.as_bytes(), algorithm, "k")
                .expect_err("mismatched key type must be refused");
            assert!(err.to_string().contains(algorithm), "{err}");
        }
    }
}
