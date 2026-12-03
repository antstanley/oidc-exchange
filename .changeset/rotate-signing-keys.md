---
"@oidc-exchange/node": minor
---

Rotate signing keys without breaking existing tokens, and add P-384 support for local keys

You can now switch to a new access token signing key without breaking tokens that are already in use, and local signing keys now support P-384 (`ES384`) alongside Ed25519. Extra public keys go under `[key_manager.verification_keys.<name>]`—they are published at `/keys` so other services can verify tokens signed by them, but `oidc-exchange` never uses them to sign new tokens.

This change responds to the NSA's December 2026 advisory on moving to post-quantum cryptography, which recommends RSA-3072 or P-384 as the minimum baseline for traditional (non-post-quantum) keys. [Some cryptographers interpret this guidance](https://words.filippo.io/nsa-advisory/) as a warning about 256-bit curves such as Ed25519 and P-256, although no attack has been published. P-384 is an interim step while post-quantum signing standards mature—it is not post-quantum itself.

**Upgrading**

- **Existing setups keep working.** Ed25519 and P-256 keys still sign tokens as before, though the service logs a startup warning for each published key that uses them.
- **Switching to P-384:** Follow the new "Rotate signing keys" guide. Before starting, make sure every app and API that verifies your tokens supports `ES384` and looks up public keys by the token's key ID (`kid`).
- **Using the updated example configs:** The example configs now expect a P-384 key, so reusing an old Ed25519 key with them will cause startup to fail. Generate a new P-384 key if you copy them. (The SQLite example's `setup.sh` leaves an existing key file untouched.)
- **Upgrading the AWS examples:** Both AWS examples now create a P-384 KMS key. Applying the updated stack to an existing deployment creates a new signing key and schedules the old one for deletion. Access tokens signed by the old key will stop verifying until clients refresh, and sign-in and refresh can fail briefly during deployment (for a few minutes on ECS). Users whose app tries to refresh during that interruption may have to sign in again. Read the upgrade section in each example's README before deploying.
- **PostgreSQL without migration permissions:** At startup, the service verifies that the required unique index exists on its own `users` table (preventing duplicate user records). Previously, a matching index in a different schema could satisfy this check. If your own `users` table is missing that index, startup will now fail.

**TLS**

- PostgreSQL TLS connections now offer hybrid post-quantum key exchange (`X25519MLKEM768`). If your PostgreSQL server supports it, it is used automatically; otherwise, connections fall back to standard TLS.

**AWS KMS errors**

- When a KMS call fails, the service log now includes the reason AWS gave, such as a missing key or a denied permission. Previously it said only `service error`. Responses to clients are unchanged.
