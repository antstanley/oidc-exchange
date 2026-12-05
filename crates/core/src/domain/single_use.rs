use crate::time::Timestamp;

/// A presence-only single-use record backing the direct ID-token grant's replay
/// protection: nonces minted for the grant and assertion-replay markers are both stored
/// as a namespaced digest key plus an expiry, and nothing else. The key is all the
/// information there is — nonce values and assertions reach storage only as SHA-256 hex
/// digests (as refresh tokens already do), never in raw form.
///
/// Records are removed by [`crate::ports::SessionRepository::take_single_use`], by
/// store-native expiry (DynamoDB TTL / Valkey `SET PX`), or by the
/// [`crate::ports::SessionRepository::cleanup_expired_sessions`] sweep where native
/// expiry does not exist.
///
/// See `01-domain-model.md` → Entities → SingleUseRecord and
/// `08-persistence.md` → Single-use records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleUseRecord {
    /// Namespaced digest key: `"nonce:<sha256hex>"` or
    /// `"assertion:<provider>:[d:]<sha256hex>"`. Never a raw nonce or raw assertion.
    pub key: String,
    /// Instant from which `put_single_use`, `take_single_use` and `single_use_exists`
    /// all treat the record as absent: it is live while `expires_at > now`.
    pub expires_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::SignedDuration;

    #[test]
    fn record_round_trips_fields() {
        let expires_at = Timestamp::now() + SignedDuration::from_mins(10);
        let record = SingleUseRecord {
            key: "nonce:abc123".to_string(),
            expires_at,
        };

        assert_eq!(record.key, "nonce:abc123");
        assert_eq!(record.expires_at, expires_at);
        // Structural equality keys on both fields: two records with different expiries
        // are different records even at the same key.
        let later = SingleUseRecord {
            key: record.key.clone(),
            expires_at: expires_at + SignedDuration::from_secs(1),
        };
        assert_ne!(record, later);
    }
}
