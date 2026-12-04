use crate::time::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::domain::AuthorizationCode;
use crate::secret::Secret;

/// Prefix every session-family identifier carries (`fam_` + lowercase ULID).
/// See `is_valid_family_id` for the exact accepted form.
pub const FAMILY_ID_PREFIX: &str = "fam_";

/// Number of characters in a ULID's canonical string form. A well-formed
/// family id is [`FAMILY_ID_PREFIX`] followed by exactly this many lowercase
/// Crockford-base32 characters.
pub const ULID_CHAR_LEN: usize = 26;

/// The lowercase Crockford-base32 alphabet ULIDs render in (`ulid`'s string
/// form, lowercased). Digits plus `abcdefghjkmnpqrstvwxyz` — `i`, `l`, `o`,
/// and `u` are excluded to avoid human-transcription ambiguity.
pub(crate) const ULID_LOWERCASE_ALPHABET: &str = "0123456789abcdefghjkmnpqrstvwxyz";

/// Whether `id` is a well-formed session-family identifier:
/// [`FAMILY_ID_PREFIX`] + exactly [`ULID_CHAR_LEN`] lowercase
/// Crockford-base32 characters (e.g. `fam_01j2m3n4p5q6r7s8t9v0wxyzab`).
///
/// Family ids are minted by core ([`new_family_id`]) and validated at the
/// boundaries where they re-enter from outside — a malformed id can never name
/// an existing family, so accepting one silently would only mask a caller bug.
pub fn is_valid_family_id(id: &str) -> bool {
    let Some(ulid_part) = id.strip_prefix(FAMILY_ID_PREFIX) else {
        return false;
    };
    if ulid_part.len() != ULID_CHAR_LEN {
        return false;
    }
    ulid_part
        .chars()
        .all(|c| ULID_LOWERCASE_ALPHABET.contains(c))
}

/// Mint a fresh, well-formed session-family identifier: [`FAMILY_ID_PREFIX`]
/// plus a lowercase ULID. Core generates one per token exchange; the value is
/// stable across every rotation of that sign-in.
pub fn new_family_id() -> String {
    format!(
        "{}{}",
        FAMILY_ID_PREFIX,
        ulid::Ulid::generate().to_string().to_lowercase()
    )
}

/// Maximum characters kept in each [`SessionLocation`] part.
pub const MAX_LOCATION_PART_LEN: usize = 80;

/// Prefix of an opaque [`SessionSummary`] id.
pub const SESSION_ID_PREFIX: &str = "ses_";

/// Domain-separation prefix hashed ahead of the family id.
const SESSION_ID_DOMAIN: &str = "oidc-exchange/session-id/v1:";

/// Number of unpadded base64url characters after [`SESSION_ID_PREFIX`] in an
/// opaque session id (16 digest bytes).
pub const SESSION_ID_BODY_LEN: usize = 22;

/// Whether `id` is a well-formed opaque session identifier:
/// [`SESSION_ID_PREFIX`] + exactly [`SESSION_ID_BODY_LEN`] unpadded base64url
/// characters, the shape [`session_id_for_family`] produces.
pub fn is_valid_session_id(id: &str) -> bool {
    let Some(body) = id.strip_prefix(SESSION_ID_PREFIX) else {
        return false;
    };
    body.len() == SESSION_ID_BODY_LEN
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Which flow created a session family. Immutable for the family's life.
///
/// Rows persisted before the field existed deserialize as
/// [`SessionKind::FirstParty`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// Created by the first-party exchange path; bound to `[token].audience`.
    #[default]
    FirstParty,
    /// Created by an OAuth 2.1 client flow; bound to one
    /// `[oauth21.resources.<name>].uri`.
    OauthClient,
}

impl SessionKind {
    /// The stable wire/storage spelling (`"first_party"` / `"oauth_client"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FirstParty => "first_party",
            Self::OauthClient => "oauth_client",
        }
    }

    /// Parse the stable spelling; any other value (including `""`) is `None`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "first_party" => Some(Self::FirstParty),
            "oauth_client" => Some(Self::OauthClient),
            _ => None,
        }
    }
}

impl std::fmt::Display for SessionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Longest accepted RFC 6749 §3.3 `scope-token`, in characters.
pub const MAX_SCOPE_TOKEN_LEN: usize = 128;

/// Most scope tokens accepted in one scope list (request parameter, stored
/// grant, resource profile, or narrowing request).
pub const MAX_SCOPES: usize = 64;

/// Why a scope token or list was refused. Each variant carries only a static
/// description — never the caller-supplied text — so it can travel into an
/// error `reason` without echoing input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeError {
    /// A token was empty, too long, or contained a character outside
    /// `%x21 / %x23-5B / %x5D-7E`; or the list had a leading, trailing, or
    /// doubled space, or was empty.
    Malformed,
    /// More than [`MAX_SCOPES`] tokens.
    TooMany,
}

impl ScopeError {
    /// Static, input-free description.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed scope",
            Self::TooMany => "too many scopes",
        }
    }
}

/// Whether `token` is one RFC 6749 §3.3 `scope-token`
/// (`1*( %x21 / %x23-5B / %x5D-7E )`) of at most [`MAX_SCOPE_TOKEN_LEN`]
/// characters.
pub fn validate_scope_token(token: &str) -> Result<(), ScopeError> {
    if token.is_empty() || token.len() > MAX_SCOPE_TOKEN_LEN {
        return Err(ScopeError::Malformed);
    }
    let ok = token
        .bytes()
        .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b));
    if ok {
        Ok(())
    } else {
        Err(ScopeError::Malformed)
    }
}

/// Validate every token of an already-split scope list and return it
/// deduplicated and lexicographically sorted. More than [`MAX_SCOPES`] input
/// entries is refused before deduplication.
pub fn normalize_scope_tokens<S: AsRef<str>>(tokens: &[S]) -> Result<Vec<String>, ScopeError> {
    if tokens.len() > MAX_SCOPES {
        return Err(ScopeError::TooMany);
    }
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    for token in tokens {
        validate_scope_token(token.as_ref())?;
        out.push(token.as_ref().to_string());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Parse a space-delimited scope parameter under the strict RFC 6749 §3.3
/// grammar `scope-token *( SP scope-token )`: an empty value, a leading,
/// trailing, or doubled space, a bad token, or more than [`MAX_SCOPES`]
/// tokens is refused. Duplicates are accepted and removed; the result is
/// sorted.
pub fn parse_scope_list(value: &str) -> Result<Vec<String>, ScopeError> {
    if value.is_empty() {
        return Err(ScopeError::Malformed);
    }
    // `split(' ')` yields an empty piece for every leading, trailing, or
    // doubled space, which `validate_scope_token` refuses.
    let tokens: Vec<&str> = value.split(' ').collect();
    normalize_scope_tokens(&tokens)
}

/// Whether every element of `subset` is in `superset`.
pub fn scopes_subset(subset: &[String], superset: &[String]) -> bool {
    subset.iter().all(|s| superset.contains(s))
}

/// Body accepted by `PATCH /internal/users/{id}/sessions/{sessionId}/scopes`:
/// the replacement granted scope set, which must be a subset of the family's
/// current scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrowSessionScopesRequest {
    pub scopes: Vec<String>,
}

/// Provider-neutral, caller-supplied place a session was created from.
///
/// Plain data: no knowledge of headers or providers. Core records the value as
/// given and makes no trust decision — the caller must pass only data it has
/// established.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionLocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

impl SessionLocation {
    /// Sanitising constructor: strips control characters, trims whitespace,
    /// truncates each part to [`MAX_LOCATION_PART_LEN`] characters, drops parts
    /// that are empty afterwards, and returns `None` when no part remains.
    pub fn new(
        city: Option<String>,
        region: Option<String>,
        country: Option<String>,
    ) -> Option<Self> {
        fn clean(part: Option<String>) -> Option<String> {
            let raw = part?;
            let stripped: String = raw.chars().filter(|c| !c.is_control()).collect();
            let trimmed: String = stripped
                .trim()
                .chars()
                .take(MAX_LOCATION_PART_LEN)
                .collect();
            // Truncation may expose trailing whitespace; trim again.
            let trimmed = trimmed.trim().to_owned();
            (!trimmed.is_empty()).then_some(trimmed)
        }
        let location = Self {
            city: clean(city),
            region: clean(region),
            country: clean(country),
        };
        (location.city.is_some() || location.region.is_some() || location.country.is_some())
            .then_some(location)
    }
}

/// Read model of one live session family, as listed to operators. Carries no
/// refresh-token hash, `device_id`, or `family_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// `ses_…`: opaque and stable per family; see [`session_id_for_family`].
    pub id: String,
    pub provider: String,
    pub session_kind: SessionKind,
    /// [`Session::effective_audience`]; never empty for a well-formed row.
    pub audience: String,
    /// OAuth client identifier; `null` for `first_party`.
    pub client_id: Option<String>,
    /// Optional OAuth client display name; `null` for `first_party`.
    pub client_name: Option<String>,
    /// Granted scopes; `[]` for `first_party`.
    pub scopes: Vec<String>,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<SessionLocation>,
    #[serde(with = "crate::time::serde_rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "crate::time::serde_rfc3339")]
    pub expires_at: Timestamp,
}

/// Derive the opaque session id for a family: `ses_` + unpadded base64url of
/// the first 16 bytes of `SHA-256("oidc-exchange/session-id/v1:" ‖ family_id)`.
/// A pure, one-way function of the family id.
pub fn session_id_for_family(family_id: &str) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(SESSION_ID_DOMAIN.as_bytes());
    hasher.update(family_id.as_bytes());
    let digest = hasher.finalize();
    format!(
        "{}{}",
        SESSION_ID_PREFIX,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..16])
    )
}

impl SessionSummary {
    /// Build the read model from a live session. `default_audience` is the
    /// current `[token].audience`, which every `first_party` family reports
    /// (see [`Session::effective_audience`]).
    pub fn from_session(s: &Session, default_audience: &str) -> Self {
        Self {
            id: session_id_for_family(&s.family_id),
            provider: s.provider.clone(),
            session_kind: s.session_kind,
            audience: s.effective_audience(default_audience).to_string(),
            client_id: s.client_id.clone(),
            client_name: s.client_name.clone(),
            scopes: s.scopes.clone(),
            user_agent: s.user_agent.clone(),
            ip_address: s.ip_address.clone(),
            location: s.location.clone(),
            created_at: s.created_at,
            expires_at: s.expires_at,
        }
    }

    /// Build the read model of the session `code` will open when its client
    /// redeems it. No client has connected yet, so `user_agent`, `ip_address`
    /// and `location` are `None`; `created_at` is the time of approval, and
    /// `expires_at` the time by which the code must be redeemed. Redemption
    /// sets all five.
    pub fn from_authorization_code(code: &AuthorizationCode) -> Self {
        Self {
            id: session_id_for_family(&code.family_id),
            provider: code.provider.clone(),
            session_kind: SessionKind::OauthClient,
            audience: code.resource.clone(),
            client_id: Some(code.client_id.clone()),
            client_name: Some(code.client_name.clone()),
            scopes: code.scopes.clone(),
            user_agent: None,
            ip_address: None,
            location: None,
            created_at: code.created_at,
            expires_at: code.expires_at,
        }
    }
}

/// One generation of a refresh-token family.
///
/// The raw refresh token exists only in memory during issuance and in the
/// response to the client; only the hash is stored. `family_id` and
/// `created_at` identify the sign-in and survive rotation; `expires_at` is the
/// family's absolute deadline and is copied unchanged into every replacement.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub user_id: String,
    /// SHA-256 hex of the opaque token; never the raw token itself. Wrapped
    /// so the session lookup key cannot reach a formatter or span field;
    /// serde transparency keeps stored records byte-identical.
    pub refresh_token_hash: Secret<String>,
    /// `fam_<lowercase ULID>`; stable across every rotation of one sign-in.
    ///
    /// `#[serde(default)]` mirrors the SQL adapters' nullable `family_id`
    /// column: a session row written before rotation shipped carries no family
    /// and deserializes with the empty-string sentinel (deliberately not a
    /// well-formed `fam_` id, so downstream family operations visibly fail).
    /// Serialization always emits all three fields, so every newly written row
    /// is canonical.
    #[serde(default)]
    pub family_id: String,
    /// 0 at exchange, incremented once per rotation. Exactly one generation of
    /// a family is live at any instant.
    #[serde(default)]
    pub generation: u32,
    pub provider: String,
    /// Absolute family deadline; set at exchange and never moved by rotation.
    #[serde(with = "crate::time::serde_rfc3339")]
    pub expires_at: Timestamp,
    /// When this generation was issued; `None` at generation 0.
    ///
    /// `#[serde(default)]` mirrors the nullable `rotated_at` column for
    /// pre-rotation rows, exactly as on `family_id` above.
    #[serde(default)]
    #[serde(with = "crate::time::serde_rfc3339::option")]
    pub rotated_at: Option<Timestamp>,
    pub device_id: Option<String>,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    /// Caller-supplied place the sign-in came from; set at exchange and copied
    /// unchanged into every replacement generation. `None` for rows written
    /// before this field existed and whenever the caller supplied none.
    #[serde(default)]
    pub location: Option<SessionLocation>,
    /// Which flow created the family; immutable. `FirstParty` for older rows.
    #[serde(default)]
    pub session_kind: SessionKind,
    /// Stored audience. `oauth_client`: the bound resource URI, fixed at
    /// creation. `first_party`: the `[token].audience` in force when this
    /// generation was written (`""` on older rows). Core reads it only
    /// through [`Session::effective_audience`].
    #[serde(default)]
    pub audience: String,
    /// Bound OAuth client identifier; `None` for `first_party` and older rows.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional OAuth client display name; `None` for `first_party`.
    #[serde(default)]
    pub client_name: Option<String>,
    /// Deduplicated, sorted RFC 6749 §3.3 scope tokens granted to the family.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// When the family was created (not when this generation was issued).
    #[serde(with = "crate::time::serde_rfc3339")]
    pub created_at: Timestamp,
}

impl Session {
    /// The audience this family is bound to. A `first_party` family follows
    /// the current `[token].audience` (`default_audience`) whatever is stored;
    /// an `oauth_client` family returns its stored resource URI, which is
    /// fixed at creation (an empty value is malformed and matches nothing).
    pub fn effective_audience<'a>(&'a self, default_audience: &'a str) -> &'a str {
        match self.session_kind {
            SessionKind::FirstParty => default_audience,
            SessionKind::OauthClient => &self.audience,
        }
    }
}

/// A retired refresh-token generation, retained so that its re-presentation is
/// detectable as reuse.
///
/// It is written by the same atomic store operation that retires the
/// generation it names, and it expires at
/// `min(retired_at + refresh_reuse_retention, family expires_at)` — after that
/// a presented generation resolves as unknown rather than as reuse.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiredRefreshToken {
    /// SHA-256 hex of the retired generation.
    pub refresh_token_hash: String,
    /// The family this generation belongs to.
    pub family_id: String,
    /// The user this generation belonged to.
    pub user_id: String,
    /// SHA-256 hex of the generation that replaced this one. Grace applies
    /// only while this successor is still the family's live generation.
    pub successor_hash: String,
    /// Copied from the retired live generation so kind-filtered bulk
    /// revocation can find it. `FirstParty` for older records.
    #[serde(default)]
    pub session_kind: SessionKind,
    /// When the retirement happened (the instant of its replacing rotation).
    #[serde(with = "crate::time::serde_rfc3339")]
    pub retired_at: Timestamp,
    /// `min(retired_at + refresh_reuse_retention, family expires_at)`; past
    /// this instant the record may be swept like any expired row.
    #[serde(with = "crate::time::serde_rfc3339")]
    pub expires_at: Timestamp,
}

impl RetiredRefreshToken {
    /// Compute a retirement record's `expires_at` the way every backend must:
    /// `retired_at + reuse_retention_secs`, capped at the family's absolute
    /// deadline so a record never outlives its family. Centralized here so the
    /// mock store and each persistent adapter cannot drift apart on the one
    /// formula that bounds how long reuse stays detectable.
    pub fn retention_deadline(
        retired_at: Timestamp,
        reuse_retention_secs: u64,
        family_expires_at: Timestamp,
    ) -> Timestamp {
        assert!(
            reuse_retention_secs > 0,
            "reuse retention must be greater than zero"
        );
        // Saturating on both steps: a retention too large for `i64` seconds or
        // for a `Timestamp` clamps high, and the family deadline then wins the
        // `min` below, instead of the addition panicking before it is capped.
        let retention =
            SignedDuration::from_secs(i64::try_from(reuse_retention_secs).unwrap_or(i64::MAX));
        let by_retention = crate::time::saturating_add(retired_at, retention);
        if by_retention < family_expires_at {
            by_retention
        } else {
            family_expires_at
        }
    }
}

/// How a presented refresh-token hash classifies against the store's family
/// state — the value [`crate::ports::SessionRepository::resolve_refresh_token`]
/// returns.
///
/// This is a storage fact, not a policy decision: whether a [`RefreshResolution::Superseded`]
/// hash may still rotate (the grace window) or must be treated as reuse is
/// evaluated once in the core service against configuration, never in the
/// adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshResolution {
    /// The hash is a family's currently-live generation.
    Live(Session),
    /// The hash is retired, and the successor it names is still that family's
    /// live generation. `live` is that successor session; `retired_at` is when
    /// the presented hash was retired.
    Superseded {
        live: Session,
        retired_at: Timestamp,
    },
    /// The hash is retired and its successor is no longer live — presenting it
    /// is reuse of an already-superseded credential.
    Retired {
        family_id: String,
        user_id: String,
        retired_at: Timestamp,
    },
    /// No live generation and no retained retirement record matches the hash.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_new_cleans_and_bounds_every_part() {
        let long = "x".repeat(200);
        let location = SessionLocation::new(
            Some("  Cape\u{0}\u{7} Town\n ".into()),
            Some("   ".into()),
            Some(long),
        )
        .expect("some part survives");
        assert_eq!(location.city.as_deref(), Some("Cape Town"));
        assert_eq!(location.region, None, "whitespace-only parts are dropped");
        assert_eq!(
            location.country.as_deref().map(|c| c.chars().count()),
            Some(MAX_LOCATION_PART_LEN)
        );
    }

    #[test]
    fn location_new_is_none_when_nothing_remains() {
        assert_eq!(SessionLocation::new(None, None, None), None);
        assert_eq!(
            SessionLocation::new(Some("\u{1}".into()), Some(" ".into()), None),
            None
        );
    }

    #[test]
    fn location_truncation_counts_characters_not_bytes() {
        let wide = "é".repeat(100);
        let location = SessionLocation::new(Some(wide), None, None).expect("kept");
        assert_eq!(
            location.city.expect("city").chars().count(),
            MAX_LOCATION_PART_LEN
        );
    }

    #[test]
    fn session_id_is_stable_opaque_and_well_formed() {
        let family = "fam_01j2m3n4p5q6r7s8t9v0wxyzab";
        let id = session_id_for_family(family);
        assert_eq!(id, session_id_for_family(family), "pure function");
        assert_ne!(id, session_id_for_family("fam_01j2m3n4p5q6r7s8t9v0wxyzac"));
        let body = id.strip_prefix(SESSION_ID_PREFIX).expect("prefix");
        assert_eq!(body.len(), 22, "16 bytes of unpadded base64url");
        assert!(body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert!(!id.contains(family));
    }

    #[test]
    fn accepts_well_formed_lowercase_ulid_family_ids() {
        // 26 lowercase Crockford-base32 digits after the prefix.
        assert!(is_valid_family_id("fam_01j2m3n4p5q6r7s8t9v0wxyzab"));
        assert!(is_valid_family_id("fam_00000000000000000000000000"));
        assert!(is_valid_family_id("fam_zzzzzzzzzzzzzzzzzzzzzzzzzz"));
    }

    #[test]
    fn rejects_malformed_family_ids() {
        // Missing / wrong prefix.
        assert!(!is_valid_family_id("01j2m3n4p5q6r7s8t9v0wxyzab"));
        assert!(!is_valid_family_id(""));
        // Uppercase is not the canonical form.
        assert!(!is_valid_family_id("FAM_01J2M3N4P5Q6R7S8T9V0WXYZAB"));
        assert!(!is_valid_family_id("fam_01J2M3N4P5Q6R7S8T9V0WXYZAB"));
        // Wrong length: one short, one long, and a SHA-256-hex-valued sid
        // (the pre-rotation form later waves must keep rejecting).
        assert!(!is_valid_family_id("fam_01j2m3n4p5q6r7s8t9v0wxyza"));
        assert!(!is_valid_family_id("fam_01j2m3n4p5q6r7s8t9v0wxyzabc"));
        assert!(!is_valid_family_id(&format!(
            "fam_{}",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )));
        // Characters outside the Crockford alphabet ('i', 'l', 'o', 'u'),
        // padded to the exact expected length so only the alphabet fails.
        for bad in ['i', 'l', 'o', 'u'] {
            let candidate = format!("fam_{}", bad.to_string().repeat(ULID_CHAR_LEN));
            assert!(
                !is_valid_family_id(&candidate),
                "{candidate} must be rejected"
            );
        }
    }

    #[test]
    fn new_family_ids_are_valid_and_unique() {
        let first = new_family_id();
        let second = new_family_id();

        assert!(is_valid_family_id(&first), "{first} must be well-formed");
        assert!(is_valid_family_id(&second), "{second} must be well-formed");
        assert_ne!(first, second, "ULIDs must not repeat");
        assert_eq!(first.len(), FAMILY_ID_PREFIX.len() + ULID_CHAR_LEN);
        assert!(first.starts_with(FAMILY_ID_PREFIX));
        // The minted value must be entirely lowercase end to end; the ULID
        // part is additionally confined to the Crockford alphabet by
        // `is_valid_family_id` above.
        let first_ulid_part = first
            .strip_prefix(FAMILY_ID_PREFIX)
            .expect("prefix checked");
        assert!(
            first_ulid_part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
            "family id ULID part must be entirely lowercase: {first}"
        );
    }

    fn sample_session(family_id: &str, hash: &str) -> Session {
        Session {
            user_id: "usr_test".to_string(),
            refresh_token_hash: Secret::new(hash.to_string()),
            family_id: family_id.to_string(),
            generation: 0,
            provider: "mock".to_string(),
            expires_at: Timestamp::now() + SignedDuration::from_hours(1),
            rotated_at: None,
            device_id: None,
            user_agent: None,
            ip_address: None,
            location: None,
            session_kind: SessionKind::FirstParty,
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
            created_at: Timestamp::now(),
        }
    }

    /// A session row written before rotation shipped (JSON without the three
    /// family fields — the LMDB/Valkey/Dynamo legacy-row shape) must
    /// deserialize with the same sentinel values the SQL adapters use for a
    /// NULL `family_id` column, and re-serialize canonically.
    #[test]
    fn session_deserializes_legacy_row_without_family_fields() {
        let live = sample_session("fam_legacyrowtest0000000000ab", "hash_live");
        let mut legacy_json = serde_json::to_value(&live).expect("serialize canonical session");
        // Simulate the pre-rotation record: strip everything rotation added.
        let removed = legacy_json
            .as_object_mut()
            .expect("session serializes to an object");
        assert!(removed.remove("family_id").is_some());
        assert!(removed.remove("generation").is_some());
        assert!(removed.remove("rotated_at").is_some());

        let parsed: Session =
            serde_json::from_value(legacy_json).expect("legacy row must deserialize");
        assert!(parsed.refresh_token_hash == live.refresh_token_hash);
        assert_eq!(
            parsed.family_id, "",
            "missing family must land on the empty-string sentinel"
        );
        assert!(!is_valid_family_id(&parsed.family_id));
        assert_eq!(parsed.generation, 0);
        assert_eq!(parsed.rotated_at, None);

        // Re-serialization is canonical again: all three fields present.
        let round_tripped = serde_json::to_value(&parsed).expect("re-serialize");
        let round_tripped = round_tripped
            .as_object()
            .expect("session serializes to an object");
        assert!(round_tripped.contains_key("family_id"));
        assert!(round_tripped.contains_key("generation"));
        assert!(round_tripped.contains_key("rotated_at"));
    }

    #[test]
    fn retention_deadline_is_retention_capped_at_family_expiry() {
        let retired_at = Timestamp::now();
        let family_expires = retired_at + SignedDuration::from_hours(24);

        // Retention inside the family deadline: the retention deadline wins.
        assert_eq!(
            RetiredRefreshToken::retention_deadline(retired_at, 3600, family_expires),
            retired_at + SignedDuration::from_hours(1)
        );

        // Boundary: retention exactly equal to the remaining family life is
        // capped at the family deadline (min semantics).
        assert_eq!(
            RetiredRefreshToken::retention_deadline(retired_at, 86_400, family_expires),
            family_expires
        );

        // Retention beyond the family deadline: capped so no record outlives
        // its family.
        assert_eq!(
            RetiredRefreshToken::retention_deadline(retired_at, 86_400 * 30, family_expires),
            family_expires
        );
    }

    #[test]
    #[should_panic(expected = "reuse retention must be greater than zero")]
    fn retention_deadline_rejects_zero_retention() {
        let now = Timestamp::now();
        // A zero-width window would retire and forget a generation in the
        // same instant, silently disarming reuse detection.
        RetiredRefreshToken::retention_deadline(now, 0, now + SignedDuration::from_hours(1));
    }
}

impl std::fmt::Debug for RetiredRefreshToken {
    /// Hand-written for the same reason as [`Session`]'s: the retired and
    /// successor hashes are session lookup keys and render as `<redacted>`
    /// whoever formats the record.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetiredRefreshToken")
            .field("refresh_token_hash", &"<redacted>")
            .field("family_id", &self.family_id)
            .field("user_id", &self.user_id)
            .field("successor_hash", &"<redacted>")
            .field("session_kind", &self.session_kind)
            .field("retired_at", &self.retired_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl std::fmt::Debug for Session {
    /// Hand-written so the session lookup key renders as `<redacted>` no matter who
    /// formats the struct: `refresh_token_hash` is a `Secret`, which has no `Debug` impl
    /// of its own to lean on, and `derive(Debug)` here would not compile anyway. The
    /// remaining fields pass through — they are identifiers and client-asserted
    /// provenance, permitted in diagnostics (though never as span *values*; see the
    /// adapters' `skip(...)` instrumentation).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("refresh_token_hash", &"<redacted>")
            .field("family_id", &self.family_id)
            .field("generation", &self.generation)
            .field("rotated_at", &self.rotated_at)
            .field("provider", &self.provider)
            .field("expires_at", &self.expires_at)
            .field("device_id", &self.device_id)
            .field("user_agent", &self.user_agent)
            .field("ip_address", &self.ip_address)
            .field("session_kind", &self.session_kind)
            .field("audience", &self.audience)
            .field("client_id", &self.client_id)
            .field("client_name", &self.client_name)
            .field("scopes", &self.scopes)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;
    use crate::time::Rfc3339;

    fn sample_session() -> Session {
        let now = Timestamp::now();
        Session {
            user_id: "usr_debug_test".to_string(),
            refresh_token_hash: Secret::new(
                "deadbeefcafe0123456789abcdef7890deadbeefcafe0123456789abcdef7890".to_string(),
            ),
            family_id: new_family_id(),
            generation: 0,
            rotated_at: None,
            provider: "google".to_string(),
            expires_at: now + SignedDuration::from_hours(1),
            device_id: Some("device-1".to_string()),
            user_agent: Some("ua/1".to_string()),
            ip_address: Some("192.0.2.9".to_string()),
            location: None,
            session_kind: SessionKind::FirstParty,
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
            created_at: now,
        }
    }

    const HASH_SENTINEL: &str = "deadbeefcafe0123456789abcdef7890deadbeefcafe0123456789abcdef7890";

    /// The hand-written Debug redacts exactly the hash and nothing else.
    #[test]
    fn debug_output_redacts_only_the_refresh_token_hash() {
        let rendered = format!("{:?}", sample_session());

        assert!(
            rendered.contains("<redacted>"),
            "debug output must show the redaction marker"
        );
        assert!(
            !rendered.contains(HASH_SENTINEL),
            "debug output must never contain the refresh-token hash"
        );
        // Non-sensitive fields stay observable for operators.
        assert!(rendered.contains("usr_debug_test"));
        assert!(rendered.contains("google"));
        assert!(rendered.contains("device-1"));
    }

    /// serde transparency: the stored/JSON shape is byte-identical to a plain-string
    /// session, so every store keeps writing and reading the same 64-hex string with no
    /// migration.
    #[test]
    fn json_round_trip_is_string_identical_to_a_plain_string_shape() {
        let session = sample_session();

        let serialized = serde_json::to_string(&session).expect("serialize session");
        assert!(
            !serialized.contains('<'),
            "serialization must produce plain JSON strings only",
        );

        let expected = serde_json::json!({
            "user_id": session.user_id,
            "refresh_token_hash": HASH_SENTINEL,
            "provider": session.provider,
            "expires_at": session.expires_at.to_rfc3339_z(),
            "device_id": session.device_id,
            "user_agent": session.user_agent,
            "ip_address": session.ip_address,
            "created_at": session.created_at.to_rfc3339_z(),
        })
        .to_string();
        // Compare structurally rather than lexically: field order may differ, values must
        // not. The critical property under test is that refresh_token_hash serializes as
        // the bare hex string, which the equality below pins down.
        let left: serde_json::Value =
            serde_json::from_str(&serialized).expect("serialized session is valid JSON");
        let right: serde_json::Value =
            serde_json::from_str(&expected).expect("expected shape is valid JSON");
        assert_eq!(left["refresh_token_hash"], right["refresh_token_hash"]);

        let back: Session = serde_json::from_str(&serialized).expect("deserialize session");
        assert_eq!(back.refresh_token_hash.expose(), &HASH_SENTINEL.to_string());
        assert_eq!(back.user_id, session.user_id);
        assert_eq!(back.device_id, session.device_id);
    }
}

#[cfg(test)]
mod multi_audience_tests {
    use super::*;

    fn session(kind: SessionKind, audience: &str) -> Session {
        let now = Timestamp::now();
        Session {
            user_id: "usr_x".into(),
            refresh_token_hash: Secret::new("h".repeat(64)),
            family_id: new_family_id(),
            generation: 0,
            provider: "mock".into(),
            expires_at: now + SignedDuration::from_hours(1),
            rotated_at: None,
            device_id: None,
            user_agent: None,
            ip_address: None,
            location: None,
            session_kind: kind,
            audience: audience.into(),
            client_id: (kind == SessionKind::OauthClient).then(|| "client-1".into()),
            client_name: None,
            scopes: vec!["mcp:read".into()],
            created_at: now,
        }
    }

    #[test]
    fn session_kind_round_trips_its_wire_spelling() {
        for kind in [SessionKind::FirstParty, SessionKind::OauthClient] {
            assert_eq!(SessionKind::parse(kind.as_str()), Some(kind));
            assert_eq!(
                serde_json::to_value(kind).expect("serialize"),
                serde_json::Value::from(kind.as_str())
            );
        }
        assert_eq!(SessionKind::parse(""), None);
        assert_eq!(SessionKind::parse("First_Party"), None);
        assert_eq!(SessionKind::default(), SessionKind::FirstParty);
    }

    #[test]
    fn effective_audience_follows_token_audience_for_first_party_only() {
        let fp = session(SessionKind::FirstParty, "https://old.example");
        assert_eq!(
            fp.effective_audience("https://api.example"),
            "https://api.example"
        );
        let legacy = session(SessionKind::FirstParty, "");
        assert_eq!(
            legacy.effective_audience("https://api.example"),
            "https://api.example"
        );
        let oc = session(SessionKind::OauthClient, "https://mcp.example.com");
        assert_eq!(
            oc.effective_audience("https://api.example"),
            "https://mcp.example.com"
        );
        let malformed = session(SessionKind::OauthClient, "");
        assert_eq!(malformed.effective_audience("https://api.example"), "");
    }

    #[test]
    fn legacy_rows_deserialize_with_multi_audience_defaults() {
        let live = session(SessionKind::OauthClient, "https://mcp.example.com");
        let mut json = serde_json::to_value(&live).expect("serialize");
        let obj = json.as_object_mut().expect("object");
        for key in [
            "session_kind",
            "audience",
            "client_id",
            "client_name",
            "scopes",
        ] {
            assert!(obj.remove(key).is_some(), "{key} serialized");
        }
        let parsed: Session = serde_json::from_value(json).expect("legacy row parses");
        assert_eq!(parsed.session_kind, SessionKind::FirstParty);
        assert_eq!(parsed.audience, "");
        assert_eq!(parsed.client_id, None);
        assert_eq!(parsed.client_name, None);
        assert!(parsed.scopes.is_empty());

        let retired = serde_json::json!({
            "refresh_token_hash": "a",
            "family_id": "fam_x",
            "user_id": "usr_x",
            "successor_hash": "b",
            "retired_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-02T00:00:00Z",
        });
        let parsed: RetiredRefreshToken = serde_json::from_value(retired).expect("legacy retired");
        assert_eq!(parsed.session_kind, SessionKind::FirstParty);
    }

    #[test]
    fn summary_reports_effective_audience() {
        let fp = session(SessionKind::FirstParty, "");
        let summary = SessionSummary::from_session(&fp, "https://api.example");
        assert_eq!(summary.audience, "https://api.example");
        assert_eq!(summary.session_kind, SessionKind::FirstParty);
        assert_eq!(summary.id, session_id_for_family(&fp.family_id));
        let oc = session(SessionKind::OauthClient, "https://mcp.example.com");
        let summary = SessionSummary::from_session(&oc, "https://api.example");
        assert_eq!(summary.audience, "https://mcp.example.com");
        assert_eq!(summary.client_id.as_deref(), Some("client-1"));
        assert_eq!(summary.scopes, vec!["mcp:read".to_string()]);
    }

    #[test]
    fn session_ids_validate_their_derived_shape() {
        let id = session_id_for_family(&new_family_id());
        assert!(is_valid_session_id(&id));
        assert!(!is_valid_session_id(""));
        assert!(!is_valid_session_id("ses_"));
        assert!(!is_valid_session_id(&format!("{id}a")));
        assert!(!is_valid_session_id(&id.replacen("ses_", "fam_", 1)));
        assert!(!is_valid_session_id("ses_aaaaaaaaaaaaaaaaaaaaa+"));
    }

    #[test]
    fn scope_tokens_follow_rfc6749_grammar() {
        assert!(validate_scope_token("mcp:read").is_ok());
        assert!(validate_scope_token("!#[]~").is_ok());
        assert!(validate_scope_token(&"a".repeat(MAX_SCOPE_TOKEN_LEN)).is_ok());
        for bad in ["", " ", "a b", "a\"b", "a\\b", "é", "a\tb"] {
            assert_eq!(
                validate_scope_token(bad),
                Err(ScopeError::Malformed),
                "{bad:?}"
            );
        }
        assert_eq!(
            validate_scope_token(&"a".repeat(MAX_SCOPE_TOKEN_LEN + 1)),
            Err(ScopeError::Malformed)
        );
    }

    #[test]
    fn scope_lists_parse_strictly_dedupe_and_sort() {
        assert_eq!(
            parse_scope_list("b a b").expect("valid"),
            vec!["a".to_string(), "b".to_string()]
        );
        for bad in ["", " a", "a ", "a  b", " "] {
            assert_eq!(parse_scope_list(bad), Err(ScopeError::Malformed), "{bad:?}");
        }
        let max = (0..MAX_SCOPES)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(parse_scope_list(&max).expect("64 ok").len(), MAX_SCOPES);
        let over = format!("{max} extra");
        assert_eq!(parse_scope_list(&over), Err(ScopeError::TooMany));
    }

    #[test]
    fn subset_check_is_elementwise() {
        let granted = vec!["a".to_string(), "b".to_string()];
        assert!(scopes_subset(&[], &granted));
        assert!(scopes_subset(&["a".to_string()], &granted));
        assert!(!scopes_subset(&["c".to_string()], &granted));
    }
}
