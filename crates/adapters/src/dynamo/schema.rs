use std::collections::HashMap;

use aws_sdk_dynamodb::types::AttributeValue;
use oidc_exchange_core::domain::{
    AuthTransaction, AuthTransactionState, AuthorizationCode, RetiredRefreshToken, Session,
    SessionKind, User, UserStatus, INITIAL_USER_VERSION,
};
use oidc_exchange_core::error::{Error, Result};
use oidc_exchange_core::time::{Rfc3339, Timestamp};
use oidc_exchange_core::Secret;

// ---------------------------------------------------------------------------
// User <-> DynamoDB Item
// ---------------------------------------------------------------------------

pub fn user_to_item(user: &User) -> HashMap<String, AttributeValue> {
    let mut item = HashMap::new();

    // Keys
    item.insert(
        "pk".to_string(),
        AttributeValue::S(format!("USER#{}", user.id)),
    );
    item.insert("sk".to_string(), AttributeValue::S("PROFILE".to_string()));

    // No GSI1 entry: lookup by provider + external_id goes through the uniqueness-guard
    // item (see `guard_to_item`) instead. Only session and retirement items carry GSI1
    // keys, and no code path queries the index.

    // Data attributes
    item.insert("id".to_string(), AttributeValue::S(user.id.clone()));
    item.insert(
        "external_id".to_string(),
        AttributeValue::S(user.external_id.clone()),
    );
    item.insert(
        "provider".to_string(),
        AttributeValue::S(user.provider.clone()),
    );

    if let Some(ref email) = user.email {
        item.insert("email".to_string(), AttributeValue::S(email.clone()));
    }
    if let Some(ref display_name) = user.display_name {
        item.insert(
            "display_name".to_string(),
            AttributeValue::S(display_name.clone()),
        );
    }

    // Serialize metadata and claims as JSON strings
    item.insert(
        "metadata".to_string(),
        AttributeValue::S(serde_json::to_string(&user.metadata).unwrap_or_default()),
    );
    item.insert(
        "claims".to_string(),
        AttributeValue::S(serde_json::to_string(&user.claims).unwrap_or_default()),
    );

    // Status as lowercase string
    item.insert(
        "status".to_string(),
        AttributeValue::S(status_to_string(&user.status)),
    );

    item.insert(
        "version".to_string(),
        AttributeValue::N(user.version.to_string()),
    );

    item.insert(
        "created_at".to_string(),
        AttributeValue::S(user.created_at.to_rfc3339()),
    );
    item.insert(
        "updated_at".to_string(),
        AttributeValue::S(user.updated_at.to_rfc3339()),
    );

    item
}

pub fn item_to_user(item: &HashMap<String, AttributeValue>) -> Result<User> {
    Ok(User {
        id: get_s(item, "id")?,
        external_id: get_s(item, "external_id")?,
        provider: get_s(item, "provider")?,
        email: get_s_opt(item, "email"),
        display_name: get_s_opt(item, "display_name"),
        metadata: get_json_map(item, "metadata")?,
        claims: get_json_map(item, "claims")?,
        status: string_to_status(&get_s(item, "status")?)?,
        version: get_version_or_default(item)?,
        created_at: parse_datetime(&get_s(item, "created_at")?)?,
        updated_at: parse_datetime(&get_s(item, "updated_at")?)?,
    })
}

// ---------------------------------------------------------------------------
// User uniqueness guard <-> DynamoDB Item
// ---------------------------------------------------------------------------

/// Sort key value for every user-uniqueness-guard item (see [`guard_to_item`]).
pub const GUARD_SK: &str = "UNIQUE";

/// Partition key for the uniqueness-guard item that makes `(provider, external_id)` unique.
pub fn guard_pk(provider: &str, external_id: &str) -> String {
    format!("EXT#{provider}#{external_id}")
}

/// Builds the uniqueness-guard item: `pk = EXT#<provider>#<external_id>`, `sk = UNIQUE`,
/// carrying the owning `user_id`. `create_user` writes this in the same `TransactWriteItems`
/// call as the user profile item, both conditioned on `attribute_not_exists(pk)`, so a
/// duplicate `(provider, external_id)` cancels the transaction instead of silently
/// overwriting — or racing past — an existing user.
pub fn guard_to_item(
    provider: &str,
    external_id: &str,
    user_id: &str,
) -> HashMap<String, AttributeValue> {
    let mut item = HashMap::new();
    item.insert(
        "pk".to_string(),
        AttributeValue::S(guard_pk(provider, external_id)),
    );
    item.insert("sk".to_string(), AttributeValue::S(GUARD_SK.to_string()));
    item.insert(
        "user_id".to_string(),
        AttributeValue::S(user_id.to_string()),
    );
    item
}

// ---------------------------------------------------------------------------
// Session <-> DynamoDB Item
// ---------------------------------------------------------------------------

pub fn session_to_item(session: &Session) -> HashMap<String, AttributeValue> {
    let mut item = HashMap::new();

    // Keys
    item.insert(
        "pk".to_string(),
        AttributeValue::S(format!("SESSION#{}", session.refresh_token_hash.expose())),
    );
    item.insert("sk".to_string(), AttributeValue::S("SESSION".to_string()));

    // GSI1 keys: the owning user's partition, and a `FAM#…` sort key that
    // groups every generation of one sign-in under its stable family id. They
    // are still written because the reference tables define the index, but no
    // code path queries it: listings and revocations read the authoritative
    // user-item roster instead, because the index is eventually consistent
    // and can omit a session written moments earlier.
    item.insert(
        "GSI1pk".to_string(),
        AttributeValue::S(format!("USER#{}", session.user_id)),
    );
    item.insert(
        "GSI1sk".to_string(),
        AttributeValue::S(format!(
            "FAM#{}#SESSION#{}",
            session.family_id,
            session.created_at.to_rfc3339()
        )),
    );

    // Data attributes
    item.insert(
        "user_id".to_string(),
        AttributeValue::S(session.user_id.clone()),
    );
    item.insert(
        "refresh_token_hash".to_string(),
        AttributeValue::S(session.refresh_token_hash.expose().clone()),
    );
    item.insert(
        "family_id".to_string(),
        AttributeValue::S(session.family_id.clone()),
    );
    item.insert(
        "generation".to_string(),
        AttributeValue::N(session.generation.to_string()),
    );
    item.insert(
        "provider".to_string(),
        AttributeValue::S(session.provider.clone()),
    );
    item.insert(
        "expires_at".to_string(),
        AttributeValue::S(session.expires_at.to_rfc3339()),
    );
    item.insert(
        "created_at".to_string(),
        AttributeValue::S(session.created_at.to_rfc3339()),
    );

    if let Some(ref rotated_at) = session.rotated_at {
        item.insert(
            "rotated_at".to_string(),
            AttributeValue::S(rotated_at.to_rfc3339()),
        );
    }

    if let Some(ref device_id) = session.device_id {
        item.insert(
            "device_id".to_string(),
            AttributeValue::S(device_id.clone()),
        );
    }
    if let Some(ref user_agent) = session.user_agent {
        item.insert(
            "user_agent".to_string(),
            AttributeValue::S(user_agent.clone()),
        );
    }
    if let Some(ref ip_address) = session.ip_address {
        item.insert(
            "ip_address".to_string(),
            AttributeValue::S(ip_address.clone()),
        );
    }
    if let Some(ref location) = session.location {
        let mut map = HashMap::new();
        for (key, part) in [
            ("city", &location.city),
            ("region", &location.region),
            ("country", &location.country),
        ] {
            if let Some(value) = part {
                map.insert(key.to_string(), AttributeValue::S(value.clone()));
            }
        }
        item.insert("location".to_string(), AttributeValue::M(map));
    }

    // Multi-audience binding. `scopes` is a List (`L` of `S`), never a
    // String Set: DynamoDB forbids empty `SS` attributes, and a list keeps
    // the canonical sorted order that the rotation and scope-narrowing
    // conditions compare element-wise.
    item.insert(
        "session_kind".to_string(),
        AttributeValue::S(session.session_kind.as_str().to_string()),
    );
    item.insert(
        "audience".to_string(),
        AttributeValue::S(session.audience.clone()),
    );
    if let Some(ref client_id) = session.client_id {
        item.insert(
            "client_id".to_string(),
            AttributeValue::S(client_id.clone()),
        );
    }
    if let Some(ref client_name) = session.client_name {
        item.insert(
            "client_name".to_string(),
            AttributeValue::S(client_name.clone()),
        );
    }
    item.insert("scopes".to_string(), scopes_attribute(&session.scopes));

    // TTL for DynamoDB automatic expiration (epoch seconds)
    item.insert(
        "ttl".to_string(),
        AttributeValue::N(session.expires_at.as_second().to_string()),
    );

    item
}

/// Encode a scope list as the `L`-of-`S` attribute session items carry. The
/// order is preserved exactly, so callers that pass the canonical (sorted,
/// deduplicated) list get element-wise equality in condition expressions.
pub fn scopes_attribute(scopes: &[String]) -> AttributeValue {
    AttributeValue::L(scopes.iter().cloned().map(AttributeValue::S).collect())
}

pub fn item_to_session(item: &HashMap<String, AttributeValue>) -> Result<Session> {
    // A session item written before rotation shipped has no family attributes.
    // They read back with the same sentinel values the SQL adapters use for a
    // NULL `family_id` column — an empty string that deliberately fails
    // `is_valid_family_id`, so downstream family operations visibly fail
    // rather than silently matching a family that does not exist. The
    // `generation` default mirrors `get_version_or_default`'s migration
    // handling of the pre-`version` user items.
    let family_id = get_s_opt(item, "family_id").unwrap_or_default();
    let rotated_at = match get_s_opt(item, "rotated_at") {
        Some(s) => Some(parse_datetime(&s)?),
        None => None,
    };

    Ok(Session {
        user_id: get_s(item, "user_id")?,
        refresh_token_hash: Secret::new(get_s(item, "refresh_token_hash")?),
        family_id,
        generation: get_generation_or_default(item)?,
        provider: get_s(item, "provider")?,
        expires_at: parse_datetime(&get_s(item, "expires_at")?)?,
        rotated_at,
        device_id: get_s_opt(item, "device_id"),
        user_agent: get_s_opt(item, "user_agent"),
        ip_address: get_s_opt(item, "ip_address"),
        location: match item.get("location") {
            Some(value) => {
                let map = value.as_m().map_err(|_| Error::StoreError {
                    detail: "session item attribute location is not a map".to_string(),
                })?;
                Some(oidc_exchange_core::domain::SessionLocation {
                    city: get_s_opt(map, "city"),
                    region: get_s_opt(map, "region"),
                    country: get_s_opt(map, "country"),
                })
            }
            None => None,
        },
        created_at: parse_datetime(&get_s(item, "created_at")?)?,
        // Items written before multi-audience sessions existed omit all five
        // attributes and read back as a first-party session with an empty
        // stored audience (core resolves it to `[token].audience`), no client,
        // and no scopes. A present-but-mistyped attribute is corruption.
        session_kind: get_session_kind_or_default(item, "session item")?,
        audience: get_s_strict(item, "audience")?.unwrap_or_default(),
        client_id: get_s_strict(item, "client_id")?,
        client_name: get_s_strict(item, "client_name")?,
        scopes: get_scopes_or_default(item)?,
    })
}

// ---------------------------------------------------------------------------
// Retired refresh token <-> DynamoDB Item
// ---------------------------------------------------------------------------

/// Sort key value for every retired-refresh-token item.
pub const RETIRED_SK: &str = "RETIRED";

/// Builds the retirement-record item: `pk = RETIRED#<hash>`, `sk = RETIRED`,
/// GSI1 filed under the owning user with a family-grouped sort key, and the
/// same numeric `ttl` attribute sessions carry so DynamoDB reaps records
/// natively when their retention deadline passes.
pub fn retired_to_item(record: &RetiredRefreshToken) -> HashMap<String, AttributeValue> {
    let mut item = HashMap::new();

    item.insert(
        "pk".to_string(),
        AttributeValue::S(format!("RETIRED#{}", record.refresh_token_hash)),
    );
    item.insert("sk".to_string(), AttributeValue::S(RETIRED_SK.to_string()));

    item.insert(
        "GSI1pk".to_string(),
        AttributeValue::S(format!("USER#{}", record.user_id)),
    );
    item.insert(
        "GSI1sk".to_string(),
        AttributeValue::S(format!(
            "FAM#{}#RETIRED#{}",
            record.family_id,
            record.retired_at.to_rfc3339()
        )),
    );

    item.insert(
        "refresh_token_hash".to_string(),
        AttributeValue::S(record.refresh_token_hash.clone()),
    );
    item.insert(
        "family_id".to_string(),
        AttributeValue::S(record.family_id.clone()),
    );
    item.insert(
        "user_id".to_string(),
        AttributeValue::S(record.user_id.clone()),
    );
    item.insert(
        "successor_hash".to_string(),
        AttributeValue::S(record.successor_hash.clone()),
    );
    item.insert(
        "retired_at".to_string(),
        AttributeValue::S(record.retired_at.to_rfc3339()),
    );
    item.insert(
        "expires_at".to_string(),
        AttributeValue::S(record.expires_at.to_rfc3339()),
    );
    item.insert(
        "session_kind".to_string(),
        AttributeValue::S(record.session_kind.as_str().to_string()),
    );
    // TTL for DynamoDB automatic expiration (epoch seconds).
    item.insert(
        "ttl".to_string(),
        AttributeValue::N(record.expires_at.as_second().to_string()),
    );

    item
}

/// Parses a retirement-record item. Every attribute is written by
/// [`retired_to_item`], so a missing or mistyped one is corruption at the
/// store-read boundary and surfaces as a store error rather than a
/// half-record that could silently disarm reuse detection.
pub fn item_to_retired(item: &HashMap<String, AttributeValue>) -> Result<RetiredRefreshToken> {
    Ok(RetiredRefreshToken {
        refresh_token_hash: get_s(item, "refresh_token_hash")?,
        family_id: get_s(item, "family_id")?,
        user_id: get_s(item, "user_id")?,
        successor_hash: get_s(item, "successor_hash")?,
        retired_at: parse_datetime(&get_s(item, "retired_at")?)?,
        expires_at: parse_datetime(&get_s(item, "expires_at")?)?,
        // Records retired before multi-audience sessions existed omit the
        // kind; every family of that era was first-party.
        session_kind: get_session_kind_or_default(item, "retirement item")?,
    })
}

/// When a session or retirement item expires.
pub fn item_expires_at(item: &HashMap<String, AttributeValue>) -> Result<Timestamp> {
    parse_datetime(&get_s(item, "expires_at")?)
}

// ---------------------------------------------------------------------------
// Single-use record <-> DynamoDB Item
// ---------------------------------------------------------------------------

/// Sort key value for every single-use-record item (see [`single_use_to_item`]).
pub const SINGLE_USE_SK: &str = "SINGLEUSE";

/// Partition key for a single-use-record item: `SINGLEUSE#<namespaced digest>`. The key
/// is the whole state — there is nothing else to store but its expiry.
pub fn single_use_pk(key: &str) -> String {
    format!("SINGLEUSE#{key}")
}

/// The attribute of a single-use record that holds its expiry to the
/// nanosecond, in the form of [`epoch_precise_attribute`]. Records written by
/// 0.7.0 and earlier do not have it.
pub const SINGLE_USE_PRECISE_EXPIRY: &str = "expires_at_precise";

/// Builds the single-use-record item: `pk = SINGLEUSE#<key>`, `sk = SINGLEUSE`, the
/// expiry, and the numeric `ttl` attribute so DynamoDB's native expiry reaps the item.
/// Storage holds only the namespaced digest and the expiry — never raw nonce/assertion
/// material.
///
/// The expiry is stored twice. `expires_at_precise` holds it to the nanosecond, so
/// that the claim's condition and the reads compare the same instant.
/// `expires_at` holds it in whole epoch seconds, rounded down, exactly as 0.7.0
/// and earlier wrote it: an instance of such a version that runs beside this one
/// during an upgrade, or after a rollback, parses `expires_at` as an integer and
/// fails on anything else, after `take_single_use` has already deleted the
/// record. `ttl` is rounded up, so DynamoDB never removes the record before it
/// has expired.
pub fn single_use_to_item(key: &str, expires_at: Timestamp) -> HashMap<String, AttributeValue> {
    let mut item = HashMap::new();
    item.insert("pk".to_string(), AttributeValue::S(single_use_pk(key)));
    item.insert(
        "sk".to_string(),
        AttributeValue::S(SINGLE_USE_SK.to_string()),
    );
    item.insert(
        "expires_at".to_string(),
        AttributeValue::N(expires_at.as_second().to_string()),
    );
    item.insert(
        SINGLE_USE_PRECISE_EXPIRY.to_string(),
        epoch_precise_attribute(expires_at),
    );
    item.insert("ttl".to_string(), epoch_ttl_attribute(expires_at));
    item
}

/// Reads back the expiry from a returned single-use item, re-validating stored data
/// rather than trusting it (dev-guidelines §Store read): the precise
/// `expires_at_precise` when the record has it, otherwise the whole epoch seconds
/// of `expires_at`, which is all that a record written by 0.7.0 or earlier holds.
pub fn item_single_use_expiry(item: &HashMap<String, AttributeValue>) -> Result<Timestamp> {
    if let Some(precise) = item.get(SINGLE_USE_PRECISE_EXPIRY) {
        return precise
            .as_n()
            .ok()
            .and_then(|raw| parse_epoch_precise(raw))
            .ok_or_else(|| Error::StoreError {
                detail: format!("invalid attribute: {SINGLE_USE_PRECISE_EXPIRY}"),
            });
    }
    let epoch = item
        .get("expires_at")
        .and_then(|v| v.as_n().ok())
        .ok_or_else(|| Error::StoreError {
            detail: "missing or invalid attribute: expires_at".to_string(),
        })?
        .parse::<i64>()
        .map_err(|e| Error::StoreError {
            detail: format!("invalid expires_at epoch seconds: {e}"),
        })?;

    Timestamp::from_second(epoch)
        .ok()
        .ok_or_else(|| Error::StoreError {
            detail: format!("expires_at epoch seconds out of range: {epoch}"),
        })
}

// ---------------------------------------------------------------------------
// OAuth 2.1 transaction / authorization code <-> DynamoDB Item
// ---------------------------------------------------------------------------

/// Sort key value for every OAuth 2.1 transaction item.
pub const AUTH_TX_SK: &str = "AUTH_TX";

/// Sort key value for every OAuth 2.1 authorization-code item.
pub const AUTH_CODE_SK: &str = "AUTH_CODE";

/// Partition key of a transaction item: `AUTH_TX#<tx_id>`.
pub fn auth_tx_pk(tx_id: &str) -> String {
    format!("AUTH_TX#{tx_id}")
}

/// Partition key of an authorization-code item: `AUTH_CODE#<code_hash>`. The
/// digest is the key; the raw code never reaches storage.
pub fn auth_code_pk(code_hash: &str) -> String {
    format!("AUTH_CODE#{code_hash}")
}

/// Sort key of the item that lists a user's recent authorization codes, in the
/// user's own partition (`pk = USER#<id>`). Besides its keys and `ttl` it holds
/// one attribute per code: the code's digest, with its `expires_at`.
pub const AUTH_CODE_INDEX_SK: &str = "AUTH_CODES";

/// Parses an [`AUTH_CODE_INDEX_SK`] item into `(code_hash, expires_at)` pairs.
pub fn item_to_auth_code_index(
    item: &HashMap<String, AttributeValue>,
) -> Result<Vec<(String, Timestamp)>> {
    item.iter()
        .filter(|(name, _)| !matches!(name.as_str(), "pk" | "sk" | "ttl"))
        .map(|(code_hash, expires_at)| {
            let expires_at = expires_at
                .as_n()
                .ok()
                .and_then(|raw| parse_epoch_precise(raw))
                // Never names the attribute, which is a digest.
                .ok_or_else(|| Error::StoreError {
                    detail: "invalid expires_at in authorization-code index".to_string(),
                })?;
            Ok((code_hash.clone(), expires_at))
        })
        .collect()
}

/// Encode an instant as the numeric attribute OAuth 2.1 items carry for
/// `expires_at` and `retain_until`, and that their condition expressions
/// compare `:now` against: decimal epoch seconds with all nine fractional
/// digits (`1767225600.123456789`). A DynamoDB number holds 38 significant
/// digits, so the instant round-trips exactly and compares numerically — the
/// deadline a caller wrote is the deadline every store read and condition
/// sees, as on the other stores.
pub fn epoch_precise_attribute(instant: Timestamp) -> AttributeValue {
    let nanos = instant.as_nanosecond();
    assert!(nanos >= 0, "OAuth 2.1 deadlines never precede the epoch");
    AttributeValue::N(format!(
        "{}.{:09}",
        nanos / NANOS_PER_SECOND,
        nanos % NANOS_PER_SECOND
    ))
}

const NANOS_PER_SECOND: i128 = 1_000_000_000;

/// Encode an instant as the whole-epoch-seconds `ttl` attribute DynamoDB's
/// native expiry requires, rounded **up** so the table never reaps an item
/// before the precise deadline stored beside it.
pub fn epoch_ttl_attribute(instant: Timestamp) -> AttributeValue {
    let nanos = instant.as_nanosecond();
    let ceil =
        nanos.div_euclid(NANOS_PER_SECOND) + i128::from(nanos.rem_euclid(NANOS_PER_SECOND) != 0);
    AttributeValue::N(ceil.to_string())
}

/// Builds the transaction item: `pk = AUTH_TX#<tx_id>`, `sk = AUTH_TX`, no GSI
/// keys (every access is a strongly consistent primary-key operation), the
/// numeric `expires_at` the transition conditions compare, and the duplicate
/// numeric `ttl` DynamoDB's native expiry reaps on. Optional fields are
/// omitted when `None`.
pub fn auth_tx_to_item(tx: &AuthTransaction) -> HashMap<String, AttributeValue> {
    let mut item = HashMap::new();
    item.insert("pk".to_string(), AttributeValue::S(auth_tx_pk(&tx.tx_id)));
    item.insert("sk".to_string(), AttributeValue::S(AUTH_TX_SK.to_string()));

    let required = [
        ("tx_id", tx.tx_id.as_str()),
        ("state", tx.state.as_str()),
        ("upstream_provider", tx.upstream_provider.as_str()),
        (
            "upstream_state_hash",
            tx.upstream_state_hash.expose().as_str(),
        ),
        (
            "upstream_nonce_hash",
            tx.upstream_nonce_hash.expose().as_str(),
        ),
        ("client_id", tx.client_id.as_str()),
        ("client_name", tx.client_name.as_str()),
        ("redirect_uri", tx.redirect_uri.as_str()),
        ("code_challenge", tx.code_challenge.as_str()),
        ("resource", tx.resource.as_str()),
    ];
    for (key, value) in required {
        item.insert(key.to_string(), AttributeValue::S(value.to_string()));
    }

    let optional = [
        ("client_uri", tx.client_uri.as_deref()),
        ("logo_uri", tx.logo_uri.as_deref()),
        ("client_state", tx.client_state.as_deref()),
        ("user_id", tx.user_id.as_deref()),
        ("email", tx.email.as_deref()),
        ("display_name", tx.display_name.as_deref()),
        (
            "nonce_hash",
            tx.nonce_hash.as_ref().map(|hash| hash.expose().as_str()),
        ),
    ];
    for (key, value) in optional {
        if let Some(value) = value {
            item.insert(key.to_string(), AttributeValue::S(value.to_string()));
        }
    }

    item.insert(
        "requested_scopes".to_string(),
        scopes_attribute(&tx.requested_scopes),
    );
    item.insert(
        "created_at".to_string(),
        AttributeValue::S(tx.created_at.to_rfc3339()),
    );
    item.insert(
        "expires_at".to_string(),
        epoch_precise_attribute(tx.expires_at),
    );
    item.insert("ttl".to_string(), epoch_ttl_attribute(tx.expires_at));
    item
}

/// Parses a transaction item strictly: every attribute
/// [`auth_tx_to_item`] always writes must be present with its written type, a
/// present optional attribute of the wrong type is corruption, and an
/// `AwaitingConsent` row must carry the consent-time `user_id` and
/// `nonce_hash` — a half-row could otherwise skip the nonce check.
pub fn item_to_auth_tx(item: &HashMap<String, AttributeValue>) -> Result<AuthTransaction> {
    let raw_state = get_s(item, "state")?;
    let state = AuthTransactionState::parse(&raw_state).ok_or_else(|| Error::StoreError {
        detail: format!("transaction item carries an unknown state: {raw_state:?}"),
    })?;
    let tx = AuthTransaction {
        tx_id: get_s(item, "tx_id")?,
        state,
        upstream_provider: get_s(item, "upstream_provider")?,
        upstream_state_hash: Secret::new(get_s(item, "upstream_state_hash")?),
        upstream_nonce_hash: Secret::new(get_s(item, "upstream_nonce_hash")?),
        client_id: get_s(item, "client_id")?,
        client_name: get_s(item, "client_name")?,
        client_uri: get_s_strict(item, "client_uri")?,
        logo_uri: get_s_strict(item, "logo_uri")?,
        redirect_uri: get_s(item, "redirect_uri")?,
        code_challenge: get_s(item, "code_challenge")?,
        resource: get_s(item, "resource")?,
        requested_scopes: get_string_list(item, "requested_scopes")?,
        client_state: get_s_strict(item, "client_state")?,
        user_id: get_s_strict(item, "user_id")?,
        email: get_s_strict(item, "email")?,
        display_name: get_s_strict(item, "display_name")?,
        nonce_hash: get_s_strict(item, "nonce_hash")?.map(Secret::new),
        created_at: parse_datetime(&get_s(item, "created_at")?)?,
        expires_at: get_epoch_seconds(item, "expires_at")?,
    };
    if tx.state == AuthTransactionState::AwaitingConsent
        && (tx.user_id.is_none() || tx.nonce_hash.is_none())
    {
        return Err(Error::StoreError {
            detail: "AwaitingConsent transaction item lacks user_id or nonce_hash".to_string(),
        });
    }
    Ok(tx)
}

/// Builds the authorization-code item: `pk = AUTH_CODE#<code_hash>`,
/// `sk = AUTH_CODE`, numeric `expires_at` / `retain_until`, `consumed_at`
/// (RFC 3339) only once redeemed, and a numeric `ttl` tracking
/// `retain_until` — the row's reap deadline.
pub fn auth_code_to_item(code: &AuthorizationCode) -> HashMap<String, AttributeValue> {
    let mut item = HashMap::new();
    item.insert(
        "pk".to_string(),
        AttributeValue::S(auth_code_pk(code.code_hash.expose())),
    );
    item.insert(
        "sk".to_string(),
        AttributeValue::S(AUTH_CODE_SK.to_string()),
    );

    let required = [
        ("code_hash", code.code_hash.expose().as_str()),
        ("family_id", code.family_id.as_str()),
        ("user_id", code.user_id.as_str()),
        ("client_id", code.client_id.as_str()),
        ("client_name", code.client_name.as_str()),
        ("redirect_uri", code.redirect_uri.as_str()),
        ("resource", code.resource.as_str()),
        ("code_challenge", code.code_challenge.as_str()),
        ("provider", code.provider.as_str()),
    ];
    for (key, value) in required {
        item.insert(key.to_string(), AttributeValue::S(value.to_string()));
    }

    item.insert("scopes".to_string(), scopes_attribute(&code.scopes));
    item.insert(
        "created_at".to_string(),
        AttributeValue::S(code.created_at.to_rfc3339()),
    );
    if let Some(consumed_at) = code.consumed_at {
        item.insert(
            "consumed_at".to_string(),
            AttributeValue::S(consumed_at.to_rfc3339()),
        );
    }
    item.insert(
        "expires_at".to_string(),
        epoch_precise_attribute(code.expires_at),
    );
    item.insert(
        "retain_until".to_string(),
        epoch_precise_attribute(code.retain_until),
    );
    item.insert("ttl".to_string(), epoch_ttl_attribute(code.retain_until));
    item
}

/// Parses an authorization-code item strictly (see [`item_to_auth_tx`]): a
/// missing or mistyped attribute is a store error, never a defaulted field
/// that could misclassify a replay.
pub fn item_to_auth_code(item: &HashMap<String, AttributeValue>) -> Result<AuthorizationCode> {
    Ok(AuthorizationCode {
        code_hash: Secret::new(get_s(item, "code_hash")?),
        family_id: get_s(item, "family_id")?,
        user_id: get_s(item, "user_id")?,
        client_id: get_s(item, "client_id")?,
        client_name: get_s(item, "client_name")?,
        redirect_uri: get_s(item, "redirect_uri")?,
        resource: get_s(item, "resource")?,
        scopes: get_string_list(item, "scopes")?,
        code_challenge: get_s(item, "code_challenge")?,
        provider: get_s(item, "provider")?,
        created_at: parse_datetime(&get_s(item, "created_at")?)?,
        expires_at: get_epoch_seconds(item, "expires_at")?,
        consumed_at: match get_s_strict(item, "consumed_at")? {
            Some(raw) => Some(parse_datetime(&raw)?),
            None => None,
        },
        retain_until: get_epoch_seconds(item, "retain_until")?,
    })
}

/// Reads a required numeric epoch-seconds attribute. Missing, non-`N`,
/// non-integer, or unrepresentable values are store errors.
fn get_epoch_seconds(item: &HashMap<String, AttributeValue>, key: &str) -> Result<Timestamp> {
    let raw = item
        .get(key)
        .and_then(|v| v.as_n().ok())
        .ok_or_else(|| Error::StoreError {
            detail: format!("missing or invalid attribute: {key}"),
        })?;
    parse_epoch_precise(raw).ok_or_else(|| Error::StoreError {
        detail: format!("invalid {key} epoch seconds"),
    })
}

/// Parse the decimal epoch seconds [`epoch_precise_attribute`] writes: a
/// non-negative integer part and an optional fraction of at most nine
/// digits (DynamoDB normalizes trailing zeros away).
fn parse_epoch_precise(raw: &str) -> Option<Timestamp> {
    let (whole, fraction) = raw.split_once('.').unwrap_or((raw, ""));
    let digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(fraction) || fraction.len() > 9 {
        return None;
    }
    let seconds = whole.parse::<i64>().ok()?;
    let nanos = format!("{fraction:0<9}").parse::<i32>().ok()?;
    Timestamp::new(seconds, nanos).ok()
}

/// Reads a required `L`-of-`S` attribute. A missing attribute, a non-list,
/// or a non-string element is a store error.
fn get_string_list(item: &HashMap<String, AttributeValue>, key: &str) -> Result<Vec<String>> {
    let list = item
        .get(key)
        .ok_or_else(|| Error::StoreError {
            detail: format!("missing attribute: {key}"),
        })?
        .as_l()
        .map_err(|_| Error::StoreError {
            detail: format!("invalid attribute: {key} is not a list"),
        })?;
    list.iter()
        .map(|element| {
            element.as_s().cloned().map_err(|_| Error::StoreError {
                detail: format!("invalid attribute: {key} holds a non-string element"),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn get_s(item: &HashMap<String, AttributeValue>, key: &str) -> Result<String> {
    item.get(key)
        .and_then(|v| v.as_s().ok())
        .map(|s| s.to_string())
        .ok_or_else(|| Error::StoreError {
            detail: format!("missing or invalid attribute: {key}"),
        })
}

fn get_s_opt(item: &HashMap<String, AttributeValue>, key: &str) -> Option<String> {
    item.get(key)
        .and_then(|v| v.as_s().ok())
        .map(|s| s.to_string())
}

/// Reads an optional string attribute strictly: absent reads as `None`, but a
/// present attribute of any type other than `S` is corruption and errors
/// rather than silently reading as absent.
fn get_s_strict(item: &HashMap<String, AttributeValue>, key: &str) -> Result<Option<String>> {
    match item.get(key) {
        Some(value) => value
            .as_s()
            .map(|s| Some(s.clone()))
            .map_err(|_| Error::StoreError {
                detail: format!("invalid attribute: {key} is not a string"),
            }),
        None => Ok(None),
    }
}

/// Parses a stored `session_kind` spelling; an unknown value is corruption.
fn parse_session_kind(raw: &str, owner: &str) -> Result<SessionKind> {
    SessionKind::parse(raw).ok_or_else(|| Error::StoreError {
        detail: format!("{owner} carries an unknown session_kind: {raw:?}"),
    })
}

/// Reads the `session_kind` attribute, treating a missing attribute (an item
/// written before multi-audience sessions existed) as
/// [`SessionKind::FirstParty`]. A mistyped or unknown value is rejected.
fn get_session_kind_or_default(
    item: &HashMap<String, AttributeValue>,
    owner: &str,
) -> Result<SessionKind> {
    match get_s_strict(item, "session_kind")? {
        Some(raw) => parse_session_kind(&raw, owner),
        None => Ok(SessionKind::FirstParty),
    }
}

/// Reads the session item's `scopes` list (`L` of `S`), treating a missing
/// attribute as the empty list. Any other attribute type, or a non-string
/// element, is corruption and errors rather than truncating the grant.
fn get_scopes_or_default(item: &HashMap<String, AttributeValue>) -> Result<Vec<String>> {
    let Some(value) = item.get("scopes") else {
        return Ok(Vec::new());
    };
    let list = value.as_l().map_err(|_| Error::StoreError {
        detail: "invalid attribute: scopes is not a list".to_string(),
    })?;
    list.iter()
        .map(|element| {
            element.as_s().cloned().map_err(|_| Error::StoreError {
                detail: "invalid attribute: scopes holds a non-string element".to_string(),
            })
        })
        .collect()
}

/// Reads the `version` attribute, treating a missing attribute (an item written before
/// the field existed) as [`INITIAL_USER_VERSION`] — the migration default.
fn get_version_or_default(item: &HashMap<String, AttributeValue>) -> Result<u64> {
    match item.get("version") {
        Some(v) => v
            .as_n()
            .map_err(|_| Error::StoreError {
                detail: "invalid attribute: version".to_string(),
            })?
            .parse::<u64>()
            .map_err(|e| Error::StoreError {
                detail: format!("invalid version: {e}"),
            }),
        None => Ok(INITIAL_USER_VERSION),
    }
}

/// Reads the session item's `generation` attribute, treating a missing
/// attribute (an item written before rotation shipped) as generation 0 — the
/// migration default for pre-rotation rows. A present-but-non-numeric value is
/// a distinct corruption failure and is rejected, not defaulted.
fn get_generation_or_default(item: &HashMap<String, AttributeValue>) -> Result<u32> {
    match item.get("generation") {
        Some(v) => v
            .as_n()
            .map_err(|_| Error::StoreError {
                detail: "invalid attribute: generation".to_string(),
            })?
            .parse::<u32>()
            .map_err(|e| Error::StoreError {
                detail: format!("invalid generation: {e}"),
            }),
        None => Ok(0),
    }
}

fn get_json_map(
    item: &HashMap<String, AttributeValue>,
    key: &str,
) -> Result<HashMap<String, serde_json::Value>> {
    match item.get(key).and_then(|v| v.as_s().ok()) {
        Some(s) => serde_json::from_str(s).map_err(|e| Error::StoreError {
            detail: format!("invalid JSON in {key}: {e}"),
        }),
        None => Ok(HashMap::new()),
    }
}

// ---------------------------------------------------------------------------
// The authoritative per-user session roster
// ---------------------------------------------------------------------------

/// One family's entry in the user item's authoritative `families` map:
/// which generation is currently live and every generation hash (live plus
/// retired, until revocation) the family has ever held. This is what makes
/// `revoke_family` complete without trusting an eventually consistent index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyRoster {
    /// The live generation's hash, or an empty string when the family
    /// currently has none (fully revoked or not yet rotated into existence).
    pub live: String,
    /// Every generation hash of this family still remembered: the live one
    /// plus each retained retirement record.
    pub members: Vec<String>,
    /// The family's kind, fixed at creation. Lets kind-filtered revocation
    /// select matching families straight from the strongly consistent
    /// roster, including live-less families with only retirement records.
    /// Entries written before the attribute existed read as
    /// [`SessionKind::FirstParty`].
    pub session_kind: SessionKind,
}

impl FamilyRoster {
    pub fn new(live: String, members: Vec<String>, session_kind: SessionKind) -> Self {
        Self {
            live,
            members,
            session_kind,
        }
    }

    /// Serialize to the nested map attribute stored under `families.<id>`.
    pub fn to_attribute(&self) -> AttributeValue {
        AttributeValue::M(HashMap::from([
            ("live".to_string(), AttributeValue::S(self.live.clone())),
            (
                "members".to_string(),
                AttributeValue::Ss(self.members.clone()),
            ),
            (
                "session_kind".to_string(),
                AttributeValue::S(self.session_kind.as_str().to_string()),
            ),
        ]))
    }

    /// Parse one `families.<id>` entry; a malformed entry is roster
    /// corruption and must surface rather than silently truncate the
    /// revocation set.
    pub fn from_attribute(value: &AttributeValue) -> Result<Self> {
        let map = value.as_m().map_err(|_| Error::StoreError {
            detail: "roster families entry is not a map".to_string(),
        })?;
        let live = map
            .get("live")
            .and_then(|v| v.as_s().ok())
            .ok_or_else(|| Error::StoreError {
                detail: "roster families entry is missing its live pointer".to_string(),
            })?
            .clone();
        let members = map
            .get("members")
            .and_then(|v| v.as_ss().ok())
            .ok_or_else(|| Error::StoreError {
                detail: "roster families entry is missing its member set".to_string(),
            })?
            .clone();
        let session_kind = get_session_kind_or_default(map, "roster families entry")?;
        Ok(Self {
            live,
            members,
            session_kind,
        })
    }
}

/// The session-revocation roster carried by the dedicated user item
/// (`pk = USER#<id>`, `sk = USER` — created alongside the `PROFILE` item and
/// distinct from it): the `sessions` string set naming every live generation,
/// and the `families` map grouping each family's generations. Every session
/// write maintains both inside the same `TransactWriteItems` as the session
/// items themselves, so a strongly consistent read of this struct is a
/// complete picture of a user's credential state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserRoster {
    pub sessions: Vec<String>,
    /// Keyed by family id.
    pub families: HashMap<String, FamilyRoster>,
}

impl UserRoster {
    /// Extract the roster from a user item. Both attributes are absent on
    /// users with no sessions yet (and on pre-rotation user items), which
    /// reads as an empty roster, not an error.
    pub fn from_item(item: &HashMap<String, AttributeValue>) -> Result<Self> {
        let sessions = match item.get("sessions") {
            Some(v) => v
                .as_ss()
                .map_err(|_| Error::StoreError {
                    detail: "user item attribute sessions is not a string set".to_string(),
                })?
                .clone(),
            None => Vec::new(),
        };

        let mut families = HashMap::new();
        if let Some(value) = item.get("families") {
            let map = value.as_m().map_err(|_| Error::StoreError {
                detail: "user item attribute families is not a map".to_string(),
            })?;
            for (family_id, entry) in map {
                families.insert(family_id.clone(), FamilyRoster::from_attribute(entry)?);
            }
        }

        debug_assert!(
            families
                .values()
                .all(|f| f.members.iter().all(|m| !m.is_empty())),
            "roster family members may not be empty strings"
        );

        Ok(Self { sessions, families })
    }

    /// Look up which family owns `hash` as its live generation.
    pub fn live_family_of(&self, hash: &str) -> Option<&FamilyRoster> {
        self.families.values().find(|family| family.live == hash)
    }
}

/// Parse a stored timestamp attribute. The error text is fixed
/// ([`oidc_exchange_core::time::ParseTimestampError`]) and never quotes the
/// stored value.
fn parse_datetime(s: &str) -> Result<Timestamp> {
    oidc_exchange_core::time::parse_rfc3339(s).map_err(|e| Error::StoreError {
        detail: format!("invalid datetime: {e}"),
    })
}

fn status_to_string(status: &UserStatus) -> String {
    match status {
        UserStatus::Active => "active".to_string(),
        UserStatus::Suspended => "suspended".to_string(),
        UserStatus::Deleted => "deleted".to_string(),
    }
}

fn string_to_status(s: &str) -> Result<UserStatus> {
    match s {
        "active" => Ok(UserStatus::Active),
        "suspended" => Ok(UserStatus::Suspended),
        "deleted" => Ok(UserStatus::Deleted),
        _ => Err(Error::StoreError {
            detail: format!("unknown user status: {s}"),
        }),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use oidc_exchange_core::time::{Rfc3339, SignedDuration, Timestamp};
    use std::collections::HashMap;

    fn sample_user() -> User {
        let now = Timestamp::now();
        let mut metadata = HashMap::new();
        metadata.insert(
            "role".to_string(),
            serde_json::Value::String("admin".to_string()),
        );
        let mut claims = HashMap::new();
        claims.insert(
            "org_id".to_string(),
            serde_json::Value::String("org_123".to_string()),
        );

        User {
            id: "usr_01abc".to_string(),
            external_id: "google|12345".to_string(),
            provider: "google".to_string(),
            email: Some("alice@example.com".to_string()),
            display_name: Some("Alice".to_string()),
            metadata,
            claims,
            status: UserStatus::Active,
            version: 3,
            created_at: now,
            updated_at: now,
        }
    }

    fn sample_session() -> Session {
        let now = Timestamp::now();
        Session {
            user_id: "usr_01abc".to_string(),
            refresh_token_hash: Secret::new("sha256_deadbeef".to_string()),
            family_id: "fam_0000000000000000000000000a".to_string(),
            generation: 0,
            provider: "google".to_string(),
            expires_at: now + SignedDuration::from_hours(24),
            rotated_at: None,
            device_id: Some("device_1".to_string()),
            user_agent: Some("Mozilla/5.0".to_string()),
            ip_address: Some("127.0.0.1".to_string()),
            location: None,
            created_at: now,
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        }
    }

    #[test]
    fn user_round_trip() {
        let user = sample_user();
        let item = user_to_item(&user);
        let restored = item_to_user(&item).expect("should parse user from item");

        assert_eq!(user.id, restored.id);
        assert_eq!(user.external_id, restored.external_id);
        assert_eq!(user.provider, restored.provider);
        assert_eq!(user.email, restored.email);
        assert_eq!(user.display_name, restored.display_name);
        assert_eq!(user.metadata, restored.metadata);
        assert_eq!(user.claims, restored.claims);
        assert_eq!(user.status, restored.status);
        assert_eq!(user.version, restored.version);
        // Datetime round-trip may lose sub-nanosecond precision, compare timestamps
        assert_eq!(
            user.created_at.as_millisecond(),
            restored.created_at.as_millisecond()
        );
        assert_eq!(
            user.updated_at.as_millisecond(),
            restored.updated_at.as_millisecond()
        );
    }

    #[test]
    fn user_round_trip_no_optional_fields() {
        let now = Timestamp::now();
        let user = User {
            id: "usr_02xyz".to_string(),
            external_id: "apple|99999".to_string(),
            provider: "apple".to_string(),
            email: None,
            display_name: None,
            metadata: HashMap::new(),
            claims: HashMap::new(),
            status: UserStatus::Suspended,
            version: INITIAL_USER_VERSION,
            created_at: now,
            updated_at: now,
        };

        let item = user_to_item(&user);
        let restored = item_to_user(&item).expect("should parse user from item");

        assert_eq!(user.id, restored.id);
        assert_eq!(user.email, restored.email);
        assert_eq!(user.display_name, restored.display_name);
        assert!(restored.metadata.is_empty());
        assert!(restored.claims.is_empty());
        assert_eq!(UserStatus::Suspended, restored.status);
        assert_eq!(INITIAL_USER_VERSION, restored.version);
    }

    #[test]
    fn user_item_has_version_attribute() {
        let user = sample_user();
        let item = user_to_item(&user);

        let version = item.get("version").expect("item should have version");
        let version_val: u64 = version
            .as_n()
            .expect("version should be N")
            .parse()
            .expect("version should be a valid u64");
        assert_eq!(version_val, user.version);
    }

    #[test]
    fn item_to_user_missing_version_defaults_to_initial_version() {
        let user = sample_user();
        let mut item = user_to_item(&user);
        item.remove("version");

        let restored = item_to_user(&item).expect("should parse user from item");
        assert_eq!(restored.version, INITIAL_USER_VERSION);
        // Sanity: every other field still round-trips even without the version attribute.
        assert_eq!(restored.id, user.id);
    }

    /// Negative-space: a `version` attribute present but not a DynamoDB `N` (number) is a
    /// distinct failure from "missing" and must be rejected, not silently defaulted.
    #[test]
    fn item_to_user_non_numeric_version_returns_error() {
        let user = sample_user();
        let mut item = user_to_item(&user);
        item.insert(
            "version".to_string(),
            AttributeValue::S("not-a-number".to_string()),
        );

        let result = item_to_user(&item);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("version"));
    }

    #[test]
    fn session_location_round_trips_and_absent_reads_none() {
        let mut session = sample_session();
        assert!(!session_to_item(&session).contains_key("location"));
        assert_eq!(
            item_to_session(&session_to_item(&session))
                .expect("parse")
                .location,
            None
        );

        let location = oidc_exchange_core::domain::SessionLocation::new(
            Some("Cape Town".into()),
            None,
            Some("ZA".into()),
        )
        .expect("location");
        session.location = Some(location.clone());
        let item = session_to_item(&session);
        assert_eq!(
            item_to_session(&item).expect("parse").location,
            Some(location)
        );
    }

    #[test]
    fn session_round_trip() {
        let session = sample_session();
        let item = session_to_item(&session);
        let restored = item_to_session(&item).expect("should parse session from item");

        assert_eq!(session.user_id, restored.user_id);
        assert!(
            session.refresh_token_hash == restored.refresh_token_hash,
            "the digest must round-trip through the item unchanged"
        );
        assert_eq!(session.provider, restored.provider);
        assert_eq!(session.device_id, restored.device_id);
        assert_eq!(session.user_agent, restored.user_agent);
        assert_eq!(session.ip_address, restored.ip_address);
        assert_eq!(
            session.expires_at.as_millisecond(),
            restored.expires_at.as_millisecond()
        );
        assert_eq!(
            session.created_at.as_millisecond(),
            restored.created_at.as_millisecond()
        );
    }

    /// The session round trip must preserve the family identity rotation is
    /// built on: `family_id`, `generation`, and `rotated_at` survive the item
    /// mapping unchanged.
    #[test]
    fn session_round_trip_preserves_family_fields() {
        let mut session = sample_session();
        session.generation = 7;
        session.rotated_at = Some(Timestamp::now());

        let item = session_to_item(&session);
        let restored = item_to_session(&item).expect("should parse session from item");

        assert_eq!(session.family_id, restored.family_id);
        assert_eq!(session.generation, restored.generation);
        assert_eq!(
            session.rotated_at.map(|ts| ts.as_millisecond()),
            restored.rotated_at.map(|ts| ts.as_millisecond())
        );
    }

    /// A session item written before rotation shipped (no family attributes)
    /// must read back with the migration defaults — empty-string family,
    /// generation 0, no rotation timestamp — mirroring
    /// `item_to_user_missing_version_defaults_to_initial_version`.
    #[test]
    fn item_to_session_missing_family_attributes_defaults_to_legacy_shape() {
        // Build from a fully-populated session (rotated_at set) so every
        // family attribute is present in the item, then strip all three to
        // simulate the pre-rotation record.
        let mut rotated = sample_session();
        rotated.generation = 3;
        rotated.rotated_at = Some(Timestamp::now());
        let mut item = session_to_item(&rotated);
        assert!(item.remove("family_id").is_some());
        assert!(item.remove("generation").is_some());
        assert!(item.remove("rotated_at").is_some());

        let restored = item_to_session(&item).expect("legacy session item must parse");
        assert_eq!(
            restored.family_id, "",
            "missing family must land on the empty-string sentinel"
        );
        assert!(!oidc_exchange_core::domain::is_valid_family_id(
            &restored.family_id
        ));
        assert_eq!(restored.generation, 0);
        assert_eq!(restored.rotated_at, None);
        // Sanity: every other field still round-trips without the family attrs.
        assert!(restored.refresh_token_hash.expose() == "sha256_deadbeef");
    }

    /// Negative-space: a `generation` attribute present but not a DynamoDB `N`
    /// is a distinct corruption failure and must be rejected, not silently
    /// defaulted to 0.
    #[test]
    fn item_to_session_non_numeric_generation_returns_error() {
        let mut item = session_to_item(&sample_session());
        item.insert(
            "generation".to_string(),
            AttributeValue::S("not-a-number".to_string()),
        );

        let result = item_to_session(&item);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("generation"));
    }

    #[test]
    fn session_round_trip_no_optional_fields() {
        let now = Timestamp::now();
        let session = Session {
            user_id: "usr_01abc".to_string(),
            refresh_token_hash: Secret::new("sha256_cafe".to_string()),
            family_id: "fam_0000000000000000000000000b".to_string(),
            generation: 0,
            provider: "atproto".to_string(),
            expires_at: now + SignedDuration::from_hours(1),
            rotated_at: None,
            device_id: None,
            user_agent: None,
            ip_address: None,
            location: None,
            created_at: now,
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        };

        let item = session_to_item(&session);
        let restored = item_to_session(&item).expect("should parse session from item");

        assert_eq!(session.user_id, restored.user_id);
        assert_eq!(session.device_id, restored.device_id);
        assert_eq!(session.user_agent, restored.user_agent);
        assert_eq!(session.ip_address, restored.ip_address);
    }

    #[test]
    fn session_item_has_ttl() {
        let session = sample_session();
        let item = session_to_item(&session);

        let ttl = item.get("ttl").expect("item should have ttl");
        let ttl_val: i64 = ttl
            .as_n()
            .expect("ttl should be N")
            .parse()
            .expect("ttl should be valid i64");
        assert_eq!(ttl_val, session.expires_at.as_second());
    }

    #[test]
    fn user_item_has_correct_keys() {
        let user = sample_user();
        let item = user_to_item(&user);

        assert_eq!(
            item.get("pk").unwrap().as_s().unwrap(),
            &format!("USER#{}", user.id)
        );
        assert_eq!(item.get("sk").unwrap().as_s().unwrap(), "PROFILE");
        assert!(
            !item.contains_key("GSI1pk"),
            "User item must not carry a GSI1pk — lookup goes through the uniqueness guard"
        );
        assert!(
            !item.contains_key("GSI1sk"),
            "User item must not carry a GSI1sk — lookup goes through the uniqueness guard"
        );
    }

    fn sample_retired() -> RetiredRefreshToken {
        let now = Timestamp::now();
        RetiredRefreshToken {
            refresh_token_hash: "sha256_retired_gen0".to_string(),
            family_id: "fam_0000000000000000000000000a".to_string(),
            user_id: "usr_01abc".to_string(),
            successor_hash: "sha256_live_gen1".to_string(),
            retired_at: now,
            expires_at: now + SignedDuration::from_hours(24),
            session_kind: Default::default(),
        }
    }

    /// The retirement record round trip must preserve every field reuse
    /// detection reads: the presented hash, its family/owner, the successor
    /// pointer, and both timestamps.
    #[test]
    fn retired_round_trip_preserves_all_fields() {
        let record = sample_retired();
        let item = retired_to_item(&record);
        let restored = item_to_retired(&item).expect("should parse retired from item");

        assert!(record.refresh_token_hash == *restored.refresh_token_hash);
        assert_eq!(record.family_id, restored.family_id);
        assert_eq!(record.user_id, restored.user_id);
        assert_eq!(record.successor_hash, restored.successor_hash);
        assert_eq!(
            record.retired_at.as_millisecond(),
            restored.retired_at.as_millisecond()
        );
        assert_eq!(
            record.expires_at.as_millisecond(),
            restored.expires_at.as_millisecond()
        );
    }

    /// Retirement items are keyed `RETIRED#<hash>` / `RETIRED`, filed under
    /// the owner's GSI1 partition with a family-grouped sort key, and carry
    /// the numeric `ttl` attribute DynamoDB reaps on.
    #[test]
    fn retired_item_has_correct_keys_and_ttl() {
        let record = sample_retired();
        let item = retired_to_item(&record);

        assert_eq!(
            item.get("pk").unwrap().as_s().unwrap(),
            &format!("RETIRED#{}", record.refresh_token_hash)
        );
        assert_eq!(item.get("sk").unwrap().as_s().unwrap(), "RETIRED");
        assert_eq!(
            item.get("GSI1pk").unwrap().as_s().unwrap(),
            &format!("USER#{}", record.user_id)
        );
        assert_eq!(
            item.get("GSI1sk").unwrap().as_s().unwrap(),
            &format!(
                "FAM#{}#RETIRED#{}",
                record.family_id,
                record.retired_at.to_rfc3339()
            )
        );

        let ttl_val: i64 = item
            .get("ttl")
            .expect("retired item should have ttl")
            .as_n()
            .expect("ttl should be N")
            .parse()
            .expect("ttl should be valid i64");
        assert_eq!(ttl_val, record.expires_at.as_second());
    }

    /// Negative-space: a retirement item missing any attribute reuse
    /// detection needs is corruption at the store-read boundary and must be
    /// rejected rather than parsed as a half-record.
    #[test]
    fn item_to_retired_missing_field_returns_error() {
        for field in [
            "refresh_token_hash",
            "family_id",
            "user_id",
            "successor_hash",
            "retired_at",
            "expires_at",
        ] {
            let mut item = retired_to_item(&sample_retired());
            assert!(item.remove(field).is_some(), "field {field} should exist");
            let result = item_to_retired(&item);
            assert!(result.is_err(), "removing {field} must fail the parse");
        }
    }

    fn oauth_session() -> Session {
        let mut session = sample_session();
        session.session_kind = SessionKind::OauthClient;
        session.audience = "https://mcp.example.com".to_string();
        session.client_id = Some("https://client.example.com/metadata.json".to_string());
        session.client_name = Some("Example Client".to_string());
        session.scopes = vec![
            "mcp:read".to_string(),
            "mcp:write".to_string(),
            "profile".to_string(),
        ];
        session
    }

    /// The multi-audience binding round trips through the item: kind,
    /// audience, client identity, and scopes (in their canonical order).
    /// `session_kind` is stored as `S` and `scopes` as `L` of `S` — never an
    /// `SS`, which could not hold the empty grant.
    #[test]
    fn session_round_trip_preserves_multi_audience_fields() {
        let session = oauth_session();
        let item = session_to_item(&session);

        assert_eq!(
            item.get("session_kind").unwrap().as_s().unwrap(),
            "oauth_client"
        );
        let scopes = item
            .get("scopes")
            .unwrap()
            .as_l()
            .expect("scopes must be stored as a list");
        assert_eq!(scopes.len(), 3);

        let restored = item_to_session(&item).expect("should parse session from item");
        assert_eq!(restored.session_kind, SessionKind::OauthClient);
        assert_eq!(restored.audience, session.audience);
        assert_eq!(restored.client_id, session.client_id);
        assert_eq!(restored.client_name, session.client_name);
        assert_eq!(restored.scopes, session.scopes, "order must be preserved");

        // The first-party defaults round trip too: an empty grant is an
        // empty list, not an absent attribute, and no client attributes.
        let first_party = sample_session();
        let item = session_to_item(&first_party);
        assert_eq!(item.get("scopes").unwrap().as_l().unwrap().len(), 0);
        assert!(!item.contains_key("client_id"));
        assert!(!item.contains_key("client_name"));
        let restored = item_to_session(&item).expect("parse first-party");
        assert_eq!(restored.session_kind, SessionKind::FirstParty);
        assert_eq!(restored.audience, "");
        assert!(restored.scopes.is_empty());
    }

    /// A session item written before multi-audience sessions existed omits
    /// all five attributes and reads back with the migration defaults.
    #[test]
    fn item_to_session_missing_multi_audience_attributes_defaults() {
        let mut item = session_to_item(&oauth_session());
        for field in [
            "session_kind",
            "audience",
            "client_id",
            "client_name",
            "scopes",
        ] {
            assert!(item.remove(field).is_some(), "field {field} should exist");
        }

        let restored = item_to_session(&item).expect("legacy session item must parse");
        assert_eq!(restored.session_kind, SessionKind::FirstParty);
        assert_eq!(restored.audience, "");
        assert_eq!(restored.client_id, None);
        assert_eq!(restored.client_name, None);
        assert!(restored.scopes.is_empty());
    }

    /// Negative-space: a present multi-audience attribute with the wrong
    /// DynamoDB type, or an unknown kind spelling, is corruption and must be
    /// rejected rather than silently defaulted.
    #[test]
    fn item_to_session_mistyped_multi_audience_attribute_returns_error() {
        let cases: Vec<(&str, AttributeValue)> = vec![
            ("session_kind", AttributeValue::N("1".to_string())),
            ("session_kind", AttributeValue::S("third_party".to_string())),
            ("session_kind", AttributeValue::S(String::new())),
            ("audience", AttributeValue::N("1".to_string())),
            ("client_id", AttributeValue::Bool(true)),
            ("client_name", AttributeValue::N("1".to_string())),
            ("scopes", AttributeValue::Ss(vec!["mcp:read".to_string()])),
            ("scopes", AttributeValue::S("mcp:read".to_string())),
            (
                "scopes",
                AttributeValue::L(vec![
                    AttributeValue::S("mcp:read".to_string()),
                    AttributeValue::N("7".to_string()),
                ]),
            ),
        ];
        for (field, value) in cases {
            let mut item = session_to_item(&oauth_session());
            item.insert(field.to_string(), value.clone());
            let result = item_to_session(&item);
            assert!(
                matches!(result, Err(Error::StoreError { .. })),
                "{field} = {value:?} must fail the parse"
            );
        }
    }

    /// The retirement record carries its family's kind; a record retired
    /// before the attribute existed reads as first-party, and a mistyped or
    /// unknown kind is rejected.
    #[test]
    fn retired_session_kind_round_trips_defaults_and_rejects_corruption() {
        let mut record = sample_retired();
        record.session_kind = SessionKind::OauthClient;
        let item = retired_to_item(&record);
        assert_eq!(
            item.get("session_kind").unwrap().as_s().unwrap(),
            "oauth_client"
        );
        assert_eq!(
            item_to_retired(&item).expect("parse").session_kind,
            SessionKind::OauthClient
        );

        let mut legacy = item.clone();
        assert!(legacy.remove("session_kind").is_some());
        assert_eq!(
            item_to_retired(&legacy).expect("legacy parse").session_kind,
            SessionKind::FirstParty
        );

        for value in [
            AttributeValue::N("1".to_string()),
            AttributeValue::S("OAUTH_CLIENT".to_string()),
        ] {
            let mut corrupt = item.clone();
            corrupt.insert("session_kind".to_string(), value);
            assert!(matches!(
                item_to_retired(&corrupt),
                Err(Error::StoreError { .. })
            ));
        }
    }

    #[test]
    fn session_item_has_correct_keys() {
        let session = sample_session();
        let item = session_to_item(&session);

        assert_eq!(
            item.get("pk").unwrap().as_s().unwrap(),
            &format!("SESSION#{}", session.refresh_token_hash.expose())
        );
        assert_eq!(item.get("sk").unwrap().as_s().unwrap(), "SESSION");
        assert_eq!(
            item.get("GSI1pk").unwrap().as_s().unwrap(),
            &format!("USER#{}", session.user_id)
        );
        // The family-grouped sort key keeps every generation of one sign-in
        // under `FAM#<family_id>#…`, so the admin listing survives rotation.
        let gsi1sk = item.get("GSI1sk").unwrap().as_s().unwrap();
        assert!(
            gsi1sk.starts_with(&format!("FAM#{}#SESSION#", session.family_id)),
            "GSI1sk must be family-grouped, got {gsi1sk}"
        );
    }

    #[test]
    fn item_to_user_missing_field_returns_error() {
        let item = HashMap::new();
        let result = item_to_user(&item);
        assert!(result.is_err());
    }

    #[test]
    fn item_to_session_missing_field_returns_error() {
        let item = HashMap::new();
        let result = item_to_session(&item);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // UserRoster parsing (the authoritative revocation roster)
    // -----------------------------------------------------------------------

    fn roster_item(
        sessions: Vec<&str>,
        families: Vec<(&str, FamilyRoster)>,
    ) -> HashMap<String, AttributeValue> {
        let mut item = HashMap::new();
        if !sessions.is_empty() {
            item.insert(
                "sessions".to_string(),
                AttributeValue::Ss(sessions.iter().map(|s| s.to_string()).collect()),
            );
        }
        if !families.is_empty() {
            item.insert(
                "families".to_string(),
                AttributeValue::M(
                    families
                        .into_iter()
                        .map(|(id, family)| (id.to_string(), family.to_attribute()))
                        .collect(),
                ),
            );
        }
        item
    }

    /// A user item with neither roster attribute — a user with no sessions
    /// yet, or one written before rosters existed — parses as an empty
    /// roster rather than erroring.
    #[test]
    fn user_roster_missing_attributes_read_as_empty() {
        let empty = UserRoster::from_item(&HashMap::new()).expect("empty item must parse");
        assert!(empty.sessions.is_empty());
        assert!(empty.families.is_empty());

        let bare_profile = roster_item(vec![], vec![]);
        let bare = UserRoster::from_item(&bare_profile).expect("bare profile must parse");
        assert!(bare.sessions.is_empty());
        assert!(bare.families.is_empty());
    }

    /// A populated user item round trips: the session set and every family
    /// entry (live pointer + member set) survive the mapping unchanged.
    #[test]
    fn user_roster_round_trips_sessions_and_families() {
        let family = FamilyRoster::new(
            "hash-gen1".to_string(),
            vec!["hash-gen0".to_string(), "hash-gen1".to_string()],
            SessionKind::OauthClient,
        );
        let item = roster_item(
            vec!["hash-gen1"],
            vec![("fam_0000000000000000000000000a", family.clone())],
        );

        let roster = UserRoster::from_item(&item).expect("populated roster must parse");
        assert_eq!(roster.sessions, vec!["hash-gen1".to_string()]);
        assert_eq!(
            roster.families.get("fam_0000000000000000000000000a"),
            Some(&family)
        );
        // The live-family lookup finds the owner of the live hash.
        assert_eq!(
            roster.live_family_of("hash-gen1").map(|f| f.live.as_str()),
            Some("hash-gen1")
        );
        assert!(roster.live_family_of("hash-gen0").is_none());
    }

    /// Negative-space: a `sessions` attribute that is not a string set is
    /// roster corruption and must surface as an error, not truncate the
    /// revocation set.
    #[test]
    fn user_roster_non_set_sessions_returns_error() {
        let mut item = HashMap::new();
        item.insert(
            "sessions".to_string(),
            AttributeValue::S("not-a-set".to_string()),
        );
        let result = UserRoster::from_item(&item);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("sessions"));
    }

    /// Negative-space: a malformed family entry (missing its member set) is
    /// rejected rather than silently shrinking what a revocation deletes.
    #[test]
    fn user_roster_malformed_family_entry_returns_error() {
        let mut families = HashMap::new();
        families.insert(
            "live".to_string(),
            AttributeValue::S("hash-gen1".to_string()),
        );
        let mut item = HashMap::new();
        item.insert(
            "sessions".to_string(),
            AttributeValue::Ss(vec!["hash-gen1".to_string()]),
        );
        item.insert(
            "families".to_string(),
            AttributeValue::M(HashMap::from([(
                "fam_0000000000000000000000000a".to_string(),
                AttributeValue::M(families),
            )])),
        );

        let result = UserRoster::from_item(&item);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("member set"));
    }

    /// A roster family entry carries its kind; an entry written before the
    /// attribute existed reads as first-party (every pre-migration family
    /// was), and a mistyped or unknown kind is roster corruption.
    #[test]
    fn family_roster_session_kind_defaults_and_rejects_corruption() {
        let family = FamilyRoster::new(
            "hash-gen0".to_string(),
            vec!["hash-gen0".to_string()],
            SessionKind::OauthClient,
        );
        let attribute = family.to_attribute();
        assert_eq!(
            FamilyRoster::from_attribute(&attribute).expect("parse"),
            family
        );

        let mut legacy = attribute.as_m().unwrap().clone();
        assert!(legacy.remove("session_kind").is_some());
        let parsed =
            FamilyRoster::from_attribute(&AttributeValue::M(legacy.clone())).expect("legacy");
        assert_eq!(parsed.session_kind, SessionKind::FirstParty);
        assert_eq!(parsed.live, "hash-gen0");

        for value in [
            AttributeValue::Bool(true),
            AttributeValue::S("service_account".to_string()),
        ] {
            let mut corrupt = legacy.clone();
            corrupt.insert("session_kind".to_string(), value);
            let result = FamilyRoster::from_attribute(&AttributeValue::M(corrupt));
            assert!(matches!(result, Err(Error::StoreError { .. })));
        }
    }

    #[test]
    fn single_use_item_round_trips_expiry_and_keys_on_the_digest() {
        let expires_at = Timestamp::now() + SignedDuration::from_mins(10);
        let key = "nonce:deadbeef01";

        let item = single_use_to_item(key, expires_at);

        assert_eq!(
            item.get("pk").unwrap().as_s().unwrap(),
            &format!("SINGLEUSE#{key}"),
            "the digest key is embedded in the partition key"
        );
        assert_eq!(item.get("sk").unwrap().as_s().unwrap(), SINGLE_USE_SK);

        let restored = item_single_use_expiry(&item).expect("expiry parses back");
        assert_eq!(
            restored, expires_at,
            "the stored expiry must round-trip to the nanosecond"
        );

        // The ttl attribute (DynamoDB native expiry) is the same instant, rounded
        // up to a whole second.
        let ttl: i64 = item
            .get("ttl")
            .unwrap()
            .as_n()
            .unwrap()
            .parse()
            .expect("ttl is numeric");
        let whole = expires_at.subsec_nanosecond() == 0;
        assert_eq!(ttl, expires_at.as_second() + i64::from(!whole));

        // `expires_at` is what 0.7.0 and earlier wrote and read: whole epoch
        // seconds, rounded down. Such an instance parses it as an integer, and
        // fails on a fraction only after it has deleted the record.
        let whole_seconds: i64 = item
            .get("expires_at")
            .unwrap()
            .as_n()
            .unwrap()
            .parse()
            .expect("an earlier version reads expires_at as an integer");
        assert_eq!(whole_seconds, expires_at.as_second());

        // A record written by such a version has no precise expiry, and still
        // reads.
        let mut legacy = item.clone();
        legacy.remove(SINGLE_USE_PRECISE_EXPIRY);
        assert_eq!(
            item_single_use_expiry(&legacy).expect("whole seconds"),
            Timestamp::from_second(expires_at.as_second()).expect("in range")
        );

        // A precise expiry that does not parse is an error; the whole seconds
        // beside it are not used in its place.
        let mut corrupt = item.clone();
        corrupt.insert(
            SINGLE_USE_PRECISE_EXPIRY.to_string(),
            AttributeValue::N("1.2.3".to_string()),
        );
        assert!(item_single_use_expiry(&corrupt).is_err());
    }

    /// Negative-space: a missing or malformed `expires_at` must be a typed StoreError,
    /// not a silently-defaulted instant — a take that misread expiry could admit a replay.
    #[test]
    fn item_single_use_expiry_rejects_missing_and_malformed_values() {
        let empty = HashMap::new();
        assert!(item_single_use_expiry(&empty).is_err());

        let mut bad = HashMap::new();
        bad.insert(
            "expires_at".to_string(),
            AttributeValue::S("not-a-number".to_string()),
        );
        assert!(item_single_use_expiry(&bad).is_err());

        // A well-formed number that is not a representable timestamp is rejected too,
        // rather than silently saturating into some far-future "live" record.
        let mut out_of_range = HashMap::new();
        out_of_range.insert(
            "expires_at".to_string(),
            AttributeValue::N(i64::MAX.to_string()),
        );
        assert!(
            item_single_use_expiry(&out_of_range).is_err(),
            "an unrepresentable epoch value must be rejected, not defaulted"
        );

        let mut negative = HashMap::new();
        negative.insert(
            "expires_at".to_string(),
            AttributeValue::N("-1".to_string()),
        );
        let parsed = item_single_use_expiry(&negative).expect("negative epoch is representable");
        assert!(
            parsed < Timestamp::now(),
            "a pre-1970-plus-one-second timestamp parses as firmly expired"
        );
    }

    fn sample_auth_tx() -> AuthTransaction {
        let created_at = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        AuthTransaction {
            tx_id: "tx_01hzzzzzzzzzzzzzzzzzzzzzzz".to_string(),
            state: AuthTransactionState::AwaitingConsent,
            upstream_provider: "google".to_string(),
            upstream_state_hash: Secret::new("a".repeat(64)),
            upstream_nonce_hash: Secret::new("b".repeat(64)),
            client_id: "client-1".to_string(),
            client_name: "Client One".to_string(),
            client_uri: Some("https://client.example.com".to_string()),
            logo_uri: Some("https://client.example.com/logo.png".to_string()),
            redirect_uri: "http://127.0.0.1:8765/callback".to_string(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string(),
            resource: "https://mcp.example.com".to_string(),
            requested_scopes: vec!["mcp:read".to_string(), "mcp:write".to_string()],
            client_state: Some("xyz".to_string()),
            user_id: Some("usr_1".to_string()),
            email: Some("u@example.com".to_string()),
            display_name: Some("User".to_string()),
            nonce_hash: Some(Secret::new("c".repeat(64))),
            created_at,
            expires_at: created_at + SignedDuration::from_mins(10),
        }
    }

    fn sample_auth_code() -> AuthorizationCode {
        let created_at = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        AuthorizationCode {
            code_hash: Secret::new("d".repeat(64)),
            family_id: "fam_01hzzzzzzzzzzzzzzzzzzzzzzz".to_string(),
            user_id: "usr_1".to_string(),
            client_id: "client-1".to_string(),
            client_name: "Client One".to_string(),
            redirect_uri: "http://127.0.0.1:8765/callback".to_string(),
            resource: "https://mcp.example.com".to_string(),
            scopes: vec!["mcp:read".to_string()],
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string(),
            provider: "google".to_string(),
            created_at,
            expires_at: created_at + SignedDuration::from_secs(60),
            consumed_at: None,
            retain_until: created_at + SignedDuration::from_secs(60),
        }
    }

    #[test]
    fn auth_tx_round_trips_full_and_sparse_with_numeric_expiry() {
        let tx = sample_auth_tx();
        let item = auth_tx_to_item(&tx);
        assert_eq!(
            item.get("pk").unwrap().as_s().unwrap(),
            &format!("AUTH_TX#{}", tx.tx_id)
        );
        assert_eq!(item.get("sk").unwrap().as_s().unwrap(), AUTH_TX_SK);
        assert!(!item.contains_key("GSI1pk"), "transactions never use GSI1");
        let expires = tx.expires_at.as_second().to_string();
        assert_eq!(
            item.get("expires_at").unwrap().as_n().unwrap(),
            &format!("{expires}.000000000")
        );
        assert_eq!(item.get("ttl").unwrap().as_n().unwrap(), &expires);
        assert_eq!(item_to_auth_tx(&item).unwrap(), tx);

        let mut sparse = sample_auth_tx();
        sparse.state = AuthTransactionState::PendingUpstream;
        sparse.client_uri = None;
        sparse.logo_uri = None;
        sparse.client_state = None;
        sparse.requested_scopes = Vec::new();
        sparse.user_id = None;
        sparse.email = None;
        sparse.display_name = None;
        sparse.nonce_hash = None;
        let item = auth_tx_to_item(&sparse);
        for absent in [
            "client_uri",
            "logo_uri",
            "client_state",
            "user_id",
            "nonce_hash",
        ] {
            assert!(
                !item.contains_key(absent),
                "{absent} must be omitted when None"
            );
        }
        assert_eq!(item_to_auth_tx(&item).unwrap(), sparse);
    }

    #[test]
    fn item_to_auth_tx_rejects_corruption() {
        let base = auth_tx_to_item(&sample_auth_tx());
        let corruptions: Vec<(&str, Option<AttributeValue>)> = vec![
            ("state", Some(AttributeValue::S("approved".to_string()))),
            (
                "expires_at",
                Some(AttributeValue::S("2030-01-01T00:00:00Z".to_string())),
            ),
            ("expires_at", Some(AttributeValue::N("-1.5".to_string()))),
            ("expires_at", Some(AttributeValue::N("1.5E3".to_string()))),
            (
                "expires_at",
                Some(AttributeValue::N("1.0000000001".to_string())),
            ),
            ("email", Some(AttributeValue::N("1".to_string()))),
            (
                "requested_scopes",
                Some(AttributeValue::S("mcp:read".to_string())),
            ),
            ("requested_scopes", None),
            ("upstream_state_hash", None),
            // An AwaitingConsent row without its nonce digest must not decode.
            ("nonce_hash", None),
        ];
        for (key, value) in corruptions {
            let mut item = base.clone();
            match value {
                Some(value) => item.insert(key.to_string(), value),
                None => item.remove(key),
            };
            assert!(
                matches!(item_to_auth_tx(&item), Err(Error::StoreError { .. })),
                "corrupt {key} must be a StoreError"
            );
        }
    }

    #[test]
    fn auth_code_round_trips_and_ttl_tracks_retain_until() {
        let code = sample_auth_code();
        let item = auth_code_to_item(&code);
        assert_eq!(
            item.get("pk").unwrap().as_s().unwrap(),
            &format!("AUTH_CODE#{}", code.code_hash.expose())
        );
        assert_eq!(item.get("sk").unwrap().as_s().unwrap(), AUTH_CODE_SK);
        assert!(!item.contains_key("consumed_at"));
        assert_eq!(item_to_auth_code(&item).unwrap(), code);

        let mut consumed = sample_auth_code();
        consumed.consumed_at = Some(Timestamp::now());
        consumed.retain_until = consumed.expires_at + SignedDuration::from_hours(1);
        let item = auth_code_to_item(&consumed);
        assert_eq!(
            item.get("ttl").unwrap().as_n().unwrap(),
            &consumed.retain_until.as_second().to_string()
        );
        assert_eq!(item_to_auth_code(&item).unwrap(), consumed);
    }

    /// OAuth 2.1 deadlines round-trip to the nanosecond (as DynamoDB hands
    /// them back, trailing zeros trimmed, too), while the native `ttl` is the
    /// deadline rounded up to a whole second so the table never reaps early.
    #[test]
    fn oauth_deadlines_keep_sub_second_precision_and_ttl_rounds_up() {
        let whole = Timestamp::from_second(1_900_000_000).unwrap();
        let precise = whole + SignedDuration::from_nanos(123_456_789);
        let mut tx = sample_auth_tx();
        tx.expires_at = precise;
        let item = auth_tx_to_item(&tx);
        assert_eq!(
            item.get("expires_at").unwrap().as_n().unwrap(),
            "1900000000.123456789"
        );
        assert_eq!(item.get("ttl").unwrap().as_n().unwrap(), "1900000001");
        assert_eq!(item_to_auth_tx(&item).unwrap().expires_at, precise);

        let mut code = sample_auth_code();
        code.expires_at = precise;
        code.retain_until = precise + SignedDuration::from_millis(500);
        let item = auth_code_to_item(&code);
        assert_eq!(item.get("ttl").unwrap().as_n().unwrap(), "1900000001");
        let restored = item_to_auth_code(&item).unwrap();
        assert_eq!(restored.expires_at, code.expires_at);
        assert_eq!(restored.retain_until, code.retain_until);

        assert_eq!(epoch_ttl_attribute(whole).as_n().unwrap(), "1900000000");
        for (raw, nanos) in [("1900000000", 0), ("1900000000.5", 500_000_000)] {
            assert_eq!(
                parse_epoch_precise(raw),
                Some(whole + SignedDuration::from_nanos(nanos)),
                "{raw}"
            );
        }
    }

    #[test]
    fn item_to_auth_code_rejects_corruption() {
        let base = auth_code_to_item(&sample_auth_code());
        let corruptions: Vec<(&str, Option<AttributeValue>)> = vec![
            ("retain_until", None),
            ("retain_until", Some(AttributeValue::S("soon".to_string()))),
            ("consumed_at", Some(AttributeValue::N("1".to_string()))),
            (
                "consumed_at",
                Some(AttributeValue::S("yesterday".to_string())),
            ),
            (
                "scopes",
                Some(AttributeValue::L(vec![AttributeValue::N("1".to_string())])),
            ),
            ("family_id", None),
        ];
        for (key, value) in corruptions {
            let mut item = base.clone();
            match value {
                Some(value) => item.insert(key.to_string(), value),
                None => item.remove(key),
            };
            assert!(
                matches!(item_to_auth_code(&item), Err(Error::StoreError { .. })),
                "corrupt {key} must be a StoreError"
            );
        }
    }
}
