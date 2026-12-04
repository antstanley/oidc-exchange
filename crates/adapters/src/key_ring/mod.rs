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
use rsa::traits::PublicKeyParts as _;

use crate::kms::{parse_spki_to_jwk, verify_locally};

/// Upper bound, in bytes, on a public-key PEM file. An RSA-4096 key is under
/// 1 KiB; anything larger is not a public key.
pub const MAX_PUBLIC_KEY_PEM_BYTES: u64 = 16 * 1024;

/// Smallest RSA modulus, in bits, accepted for a published key. The admin UI
/// refuses a whole JWKS that contains a weaker one.
const MIN_RSA_MODULUS_BITS: u32 = 2048;

/// Largest RSA modulus, in bits, accepted for a published key: the largest RSA
/// key the KMS adapter can sign with, so no larger key was ever a signing key. The admin UI refuses a whole JWKS whose modulus exceeds its own
/// bound, and verification cost grows with the modulus.
const MAX_RSA_MODULUS_BITS: u32 = 4096;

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
    if jwk["kty"] == "RSA" {
        check_rsa_modulus(spki_der)?;
    }
    Ok(jwk)
}

/// Refuse an RSA key whose modulus is outside the accepted range. The size is
/// counted in bits: a 2047-bit modulus fills as many bytes as a 2048-bit one.
fn check_rsa_modulus(spki_der: &[u8]) -> Result<()> {
    let key = rsa::PublicKey::from_public_key_der(spki_der).map_err(|e| Error::KeyError {
        detail: format!("failed to parse RSA public key: {e}"),
    })?;
    let modulus_bits = key.n().bit_width();
    if modulus_bits < MIN_RSA_MODULUS_BITS {
        return Err(Error::KeyError {
            detail: format!(
                "RSA public key must be at least {MIN_RSA_MODULUS_BITS} bits, got {modulus_bits}"
            ),
        });
    }
    if modulus_bits > MAX_RSA_MODULUS_BITS {
        return Err(Error::KeyError {
            detail: format!(
                "RSA public key must be at most {MAX_RSA_MODULUS_BITS} bits, got {modulus_bits}"
            ),
        });
    }
    Ok(())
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

    /// An RSA key pair of `bits` bits: the private key and its SPKI PEM.
    fn rsa_key_pair(bits: usize) -> (rsa::PrivateKey, String) {
        use rsa::pkcs8::EncodePublicKey as _;
        let private = rsa::PrivateKey::new(&mut rand::rng(), bits).expect("RSA key generates");
        let public = private
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("RSA public key encodes as SPKI PEM");
        (private, public)
    }

    #[tokio::test]
    async fn an_rsa_verification_key_verifies_only_under_its_own_algorithm() {
        use rsa::signature::{SignatureEncoding as _, Signer as _};

        let (private, public) = rsa_key_pair(2048);
        let (signer, _) = key_pair(SigningAlgorithm::ES384, "new");
        let retired = VerifyOnlyKey::from_pem(&public, SigningAlgorithm::RS256, "rsa").unwrap();
        let ring = KeyRing::new(Box::new(signer), vec![retired]).unwrap();

        let jwks = ring.public_jwks().await.unwrap();
        assert_eq!(jwks[1]["kty"], "RSA");
        assert_eq!(jwks[1]["alg"], "RS256");
        assert_eq!(ring.published_algorithms(), ["ES384", "RS256"]);

        let signature = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(private)
            .sign(b"token")
            .to_vec();
        let verify = |alg, payload| ring.verify_with("rsa", alg, payload, &signature);
        assert!(verify("RS256", b"token").await.unwrap());
        assert!(!verify("RS256", b"tampered").await.unwrap());
        assert!(!verify("PS256", b"token").await.unwrap());
        assert!(!verify("RS384", b"token").await.unwrap());
    }

    /// DER tag-length-value with a definite length of up to 65,535 bytes.
    fn der(tag: u8, value: &[u8]) -> Vec<u8> {
        let length = u16::try_from(value.len()).expect("test DER value fits two length bytes");
        let mut encoded = vec![tag];
        match length {
            0..=0x7f => encoded.push(length as u8),
            0x80..=0xff => encoded.extend([0x81, length as u8]),
            _ => encoded.extend([&[0x82][..], &length.to_be_bytes()].concat()),
        }
        encoded.extend(value);
        encoded
    }

    /// SPKI PEM of an RSA public key whose modulus is exactly `modulus_bits`
    /// long. The modulus is not a product of two primes: loading a key reads its
    /// size and never needs a signature, so no slow key generation is needed.
    fn rsa_public_pem(modulus_bits: usize) -> String {
        const RSA_ALGORITHM: [u8; 15] = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        // All ones below the top bit. DER needs a leading zero octet only when the
        // first value octet has its high bit set.
        let mut modulus = vec![0xff; modulus_bits.div_ceil(8)];
        modulus[0] >>= modulus.len() * 8 - modulus_bits;
        if modulus[0] & 0x80 != 0 {
            modulus.insert(0, 0x00);
        }
        let key = der(
            0x30,
            &[der(0x02, &modulus), der(0x02, &[0x01, 0x00, 0x01])].concat(),
        );
        let spki = der(
            0x30,
            &[
                RSA_ALGORITHM.to_vec(),
                der(0x03, &[vec![0x00], key].concat()),
            ]
            .concat(),
        );
        let body = base64::engine::general_purpose::STANDARD.encode(spki);
        // RFC 7468 wraps the body at 64 characters; base64 is ASCII.
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
            .collect();
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            lines.join("\n")
        )
    }

    /// The accepted modulus range is 2048 to 4096 bits, inclusive at both ends.
    #[test]
    fn rsa_verification_keys_are_bounded_at_both_ends() {
        let load = |modulus_bits: usize| {
            let public = rsa_public_pem(modulus_bits);
            VerifyOnlyKey::from_pem(&public, SigningAlgorithm::PS256, "rsa")
        };

        assert!(load(2048).is_ok(), "2048 bits");
        assert!(load(4096).is_ok(), "4096 bits");
        // One bit either side of the range. A 2047-bit modulus still fills 256 bytes.
        let too_small = load(2047).expect_err("2047 bits").to_string();
        assert!(
            too_small.contains("at least 2048 bits, got 2047"),
            "{too_small}"
        );
        let too_large = load(4097).expect_err("4097 bits").to_string();
        assert!(
            too_large.contains("at most 4096 bits, got 4097"),
            "{too_large}"
        );
    }

    /// The KMS adapter relies on the port's provided methods, so the ring must
    /// reach its key through them. The public key is seeded: nothing calls AWS.
    #[tokio::test]
    async fn a_kms_signer_is_published_and_verified_through_the_ring() {
        use p384::ecdsa::signature::Signer as _;
        use p384::pkcs8::EncodePublicKey as _;

        let kms_key = p384::ecdsa::SigningKey::generate();
        let spki = kms_key.verifying_key().to_public_key_der().unwrap();
        let signer = crate::kms::KmsKeyManager::with_public_key_for_tests(
            SigningAlgorithm::ES384,
            "kms",
            spki.as_bytes(),
        );
        let (old, old_public) = key_pair(SigningAlgorithm::EdDSA, "old");
        let retired = VerifyOnlyKey::from_pem(&old_public, SigningAlgorithm::EdDSA, "old").unwrap();
        let ring = KeyRing::new(Box::new(signer), vec![retired]).unwrap();

        let jwks = ring.public_jwks().await.unwrap();
        assert_eq!(
            (&jwks[0]["kid"], &jwks[0]["crv"]),
            (&"kms".into(), &"P-384".into())
        );
        assert_eq!(jwks[1], old.public_jwk().await.unwrap());
        assert_eq!(ring.published_algorithms(), ["ES384", "EdDSA"]);

        let kms_signature: p384::ecdsa::Signature = kms_key.sign(b"token");
        let kms_signature = kms_signature.to_bytes().to_vec();
        let old_signature = old.sign(b"token").await.unwrap();
        let verify = |kid, alg, sig| ring.verify_with(kid, alg, b"token", sig);
        assert!(verify("kms", "ES384", &kms_signature).await.unwrap());
        assert!(verify("old", "EdDSA", &old_signature).await.unwrap());
        // Neither key answers to the other's kid or algorithm.
        assert!(!verify("kms", "EdDSA", &old_signature).await.unwrap());
        assert!(!verify("old", "ES384", &kms_signature).await.unwrap());
        assert!(!verify("kms", "ES384", &old_signature).await.unwrap());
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
