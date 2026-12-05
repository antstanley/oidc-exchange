---
"@oidc-exchange/node": patch
---

Parse EC public keys by their curve, and log key-store failures when an operator token is checked

- **Compressed EC keys.** A verification-only public key (`[key_manager.verification_keys.*]`) whose PEM holds a compressed EC point was refused at startup with "SPKI DER too short". It is now accepted and published at `GET /keys` with its uncompressed coordinates.
- **A KMS key of the wrong curve.** With `[key_manager] adapter = "kms"`, a P-384 or P-521 key configured as `ES256` (or a similar mismatch) was usually refused by `GET /keys`, but about one key in 256 was published as a P-256 key that does not exist. Such a key is now always refused, because the public key is parsed by its curve.
- **Operator tokens and key-store failures.** When the key manager failed while an operator token's signature was checked, for example because KMS could not be reached, the token was refused with `401` and nothing was logged. The failure is now logged at error level, with the key manager's message. The answer to the caller is unchanged.
- **Ed25519 signatures of the wrong length.** The local key manager reported a malformed Ed25519 signature as a key error rather than as a signature that does not verify. It now answers `false`, as for ES384, so a malformed token is not logged as a key-store failure.
