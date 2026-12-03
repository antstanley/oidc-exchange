---
"@oidc-exchange/node": minor
---

Rotate signing keys without invalidating tokens, and support local P-384 keys

You can now change the key that signs access tokens without invalidating tokens already issued, and local keys can use P-384 (`ES384`). Extra public keys go in `[key_manager.verification_keys.<name>]`; they verify tokens and never sign.

This follows the NSA's December 2026 post-quantum advisory, which names RSA-3072 or P-384 as the classical baseline. [Some cryptographers read it](https://words.filippo.io/nsa-advisory/) as a warning about Ed25519 and P-256. No attack has been published. P-384 is an interim step, not post-quantum.

**Upgrading**

- **Existing configurations keep working.** Ed25519 and P-256 keys still sign, but each published one now logs a startup warning.
- **To move to P-384,** follow the new "Rotate signing keys" guide. First check that everything verifying your tokens supports ES384 and selects keys by `kid`.
- **If you copy the updated example configs, generate a new key.** They now expect P-384, so an existing Ed25519 key fails at startup. The SQLite example's `setup.sh` keeps a key that already exists.
- **The AWS examples now create a P-384 KMS key.** Re-applying one to an existing stack creates a new signing key and schedules the old one for deletion, so access tokens signed by the old key stop verifying and clients must refresh. Sign-in can also fail during the deploy, for a few minutes on ECS. Follow the upgrade steps in each example's README first.
- **Postgres without migration rights:** startup now fails if the unique identity index is missing from the service's own `users` table. A copy in another schema used to satisfy the check.

**TLS**

- Postgres connections now offer post-quantum key exchange (X25519MLKEM768). It is used when the Postgres server supports it; otherwise the connection falls back to classical key exchange.
