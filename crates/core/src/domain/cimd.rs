//! OAuth 2.1 Client ID Metadata Documents (CIMD,
//! `draft-ietf-oauth-client-id-metadata-document`): the pure, I/O-free half of
//! CIMD client resolution.
//!
//! - [`validate_cimd_client_id_url`] — the pre-network `client_id` URL rules
//!   (`invalid_url`), run before any host-policy, DNS, or HTTP work.
//! - [`validate_cimd_document`] — parses fetched bytes into the validated,
//!   sanitised [`ClientMetadataDocument`] (or the closed
//!   [`CimdRejectionReason`] that refused it).
//! - [`match_cimd_redirect_uri`] — the CIMD `redirect_uri` comparison at
//!   `GET /authorize`, with RFC 8252 §7.3 loopback-IP port flexibility.
//! - [`sanitize_cimd_client_name`] / [`sanitize_cimd_display_uri`] — the
//!   display-field sanitisers, mirroring
//!   [`crate::domain::SessionLocation::new`].
//!
//! The network half (SSRF-hardened fetch, IP blocklist, bounded cache) lives
//! in `oidc_exchange_adapters::cimd`. See `03-service-flows.md` → CIMD client
//! resolution.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::config::{validate_redirect_uri, HttpsUrl};
use crate::domain::oauth21::{ResolvedClient, TokenEndpointAuthMethod};

/// Longest accepted CIMD `client_id` URL, `redirect_uris` entry, requested
/// `redirect_uri`, and display URI, in bytes.
pub const MAX_CIMD_URL_LEN: usize = 2048;
/// Most `redirect_uris` entries a metadata document may list.
pub const MAX_CIMD_REDIRECT_URIS: usize = 32;
/// Longest sanitised `client_name`, in Unicode scalar values. Also bounds the
/// host fallback used when a document carries no `client_name`.
pub const MAX_CIMD_CLIENT_NAME_CHARS: usize = 120;
/// Longest `client_id` carried in a `CimdFetchRejected` audit event's
/// `detail.client_id`, in Unicode scalar values.
pub const MAX_CIMD_AUDIT_CLIENT_ID_CHARS: usize = 256;

// ---------------------------------------------------------------------------
// Rejection reasons
// ---------------------------------------------------------------------------

/// Closed classification of every CIMD fetch or validation refusal. Populates
/// `AuditEvent.detail.reason` on the mandatory `CimdFetchRejected` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CimdRejectionReason {
    /// A blocked IP literal, a blocked DNS answer, a host-policy refusal, or
    /// a `3xx` redirect.
    SsrfBlocked,
    /// The `client_id` failed the pre-network URL rules.
    InvalidUrl,
    /// The single `timeout_ms` budget expired (single-flight wait, permit
    /// wait, DNS, connect, TLS, headers, or body).
    Timeout,
    /// The body exceeded `max_body_bytes` (declared or streamed).
    Oversized,
    /// A non-`200` status, a transport/TLS fault, or a DNS failure / empty
    /// answer.
    FetchFailed,
    /// `Content-Type` missing or not `application/json`.
    InvalidContentType,
    /// The body is not a well-formed metadata JSON object.
    InvalidJson,
    /// The document's `client_id` is missing, not a string, or differs from
    /// the requested URL.
    ClientIdMismatch,
    /// The requested `redirect_uri` matches no registered entry.
    RedirectUriMismatch,
    /// A confidential-client auth method or client secret was declared.
    UnsupportedAuthMethod,
}

impl CimdRejectionReason {
    /// Every reason, in declaration order.
    pub const ALL: [Self; 10] = [
        Self::SsrfBlocked,
        Self::InvalidUrl,
        Self::Timeout,
        Self::Oversized,
        Self::FetchFailed,
        Self::InvalidContentType,
        Self::InvalidJson,
        Self::ClientIdMismatch,
        Self::RedirectUriMismatch,
        Self::UnsupportedAuthMethod,
    ];

    /// The stable snake_case wire spelling (identical to the serde form).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SsrfBlocked => "ssrf_blocked",
            Self::InvalidUrl => "invalid_url",
            Self::Timeout => "timeout",
            Self::Oversized => "oversized",
            Self::FetchFailed => "fetch_failed",
            Self::InvalidContentType => "invalid_content_type",
            Self::InvalidJson => "invalid_json",
            Self::ClientIdMismatch => "client_id_mismatch",
            Self::RedirectUriMismatch => "redirect_uri_mismatch",
            Self::UnsupportedAuthMethod => "unsupported_auth_method",
        }
    }
}

impl fmt::Display for CimdRejectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A CIMD refusal: the closed [`CimdRejectionReason`] plus an operator-facing
/// `detail` for the tracing warn line. `detail` may name the `client_id`
/// host, an HTTP status, a declared `Content-Length`, or the violated rule; it
/// never carries response body bytes or resolved IP addresses.
///
/// Converts into [`crate::error::Error::CimdRejected`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CimdRejection {
    pub reason: CimdRejectionReason,
    pub detail: String,
}

impl CimdRejection {
    pub fn new(reason: CimdRejectionReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for CimdRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason, self.detail)
    }
}

impl std::error::Error for CimdRejection {}

impl From<CimdRejection> for crate::error::Error {
    fn from(rejection: CimdRejection) -> Self {
        Self::CimdRejected {
            reason: rejection.reason,
            detail: rejection.detail,
        }
    }
}

/// The bounded `client_id` an audit event may carry: control characters
/// stripped, truncated to [`MAX_CIMD_AUDIT_CLIENT_ID_CHARS`].
pub fn sanitize_cimd_audit_client_id(client_id: &str) -> String {
    client_id
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_CIMD_AUDIT_CLIENT_ID_CHARS)
        .collect()
}

/// The `detail` map of a mandatory `SecurityEvent::CimdFetchRejected` audit
/// event: `reason` (the snake_case [`CimdRejectionReason`]) and `client_id`
/// (via [`sanitize_cimd_audit_client_id`]). Nothing else — never response
/// bodies or resolved IPs.
pub fn cimd_audit_detail(reason: CimdRejectionReason, client_id: &str) -> HashMap<String, Value> {
    HashMap::from([
        (
            "reason".to_string(),
            Value::String(reason.as_str().to_string()),
        ),
        (
            "client_id".to_string(),
            Value::String(sanitize_cimd_audit_client_id(client_id)),
        ),
    ])
}

// ---------------------------------------------------------------------------
// client_id URL validation
// ---------------------------------------------------------------------------

/// A `client_id` that passed every pre-network rule of
/// [`validate_cimd_client_id_url`]. Carries the verbatim string (the cache
/// key and the value a document's `client_id` must equal), the parsed URL the
/// fetcher requests, the ASCII-lowercase host, and the effective port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CimdClientIdUrl {
    raw: String,
    url: url::Url,
    host: String,
    ip: Option<IpAddr>,
    port: u16,
}

impl CimdClientIdUrl {
    /// The `client_id` exactly as presented.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// The parsed URL (WHATWG / `reqwest`'s parser).
    pub fn url(&self) -> &url::Url {
        &self.url
    }

    /// ASCII-lowercase host as `url::Url` serialises it (an IPv6 literal
    /// keeps its brackets).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The address an IP-literal host denotes (after WHATWG IPv4 shorthand,
    /// octal, hex, and integer normalisation), or `None` for a DNS name.
    pub fn ip_literal(&self) -> Option<IpAddr> {
        self.ip
    }

    /// Explicit port, else 443.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// The pre-network `client_id` URL rules (`03-service-flows.md` → CIMD client
/// resolution, step 3). Every failure is
/// [`CimdRejectionReason::InvalidUrl`]:
///
/// - ASCII-only, non-empty, at most [`MAX_CIMD_URL_LEN`] bytes, no control
///   characters, ASCII whitespace, or backslash;
/// - exact lowercase `https://` prefix;
/// - no `?` and no `#` anywhere;
/// - no `@` or `%` in the raw authority, and no parsed userinfo;
/// - raw path (inspected before dot-segment normalisation) starts with `/`,
///   is longer than `/`, has at least one non-empty segment, and has no `.`
///   or `..` segment, literally or after case-insensitive `%2e` decoding;
/// - parses via `url::Url` with a non-empty host, no trailing-dot DNS host,
///   and no explicit port `0`.
pub fn validate_cimd_client_id_url(raw: &str) -> Result<CimdClientIdUrl, CimdRejection> {
    let reject = |rule: &str| CimdRejection::new(CimdRejectionReason::InvalidUrl, rule);

    if raw.is_empty() {
        return Err(reject("client_id is empty"));
    }
    if raw.len() > MAX_CIMD_URL_LEN {
        return Err(reject("client_id is longer than 2048 bytes"));
    }
    if !raw.is_ascii() {
        return Err(reject("client_id contains non-ASCII characters"));
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return Err(reject(
            "client_id contains control characters, whitespace, or a backslash",
        ));
    }
    let Some(after_scheme) = raw.strip_prefix("https://") else {
        return Err(reject("client_id must start with lowercase https://"));
    };
    if raw.contains('?') {
        return Err(reject("client_id must not carry a query string"));
    }
    if raw.contains('#') {
        return Err(reject("client_id must not carry a fragment"));
    }

    let (authority, path) = match after_scheme.find('/') {
        Some(slash) => after_scheme.split_at(slash),
        None => (after_scheme, ""),
    };
    if authority.is_empty() {
        return Err(reject("client_id has an empty authority"));
    }
    if authority.contains('@') {
        return Err(reject("client_id must not carry userinfo"));
    }
    if authority.contains('%') {
        return Err(reject("client_id host must not be percent-encoded"));
    }
    check_raw_path(path).map_err(reject)?;

    let url = url::Url::parse(raw).map_err(|_| reject("client_id is not a parseable URL"))?;
    if url.scheme() != "https" {
        return Err(reject("client_id must use the https scheme"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(reject("client_id must not carry userinfo"));
    }
    let (host, ip) = match url.host() {
        Some(url::Host::Domain(domain)) => {
            if domain.is_empty() {
                return Err(reject("client_id has an empty host"));
            }
            if domain.ends_with('.') {
                return Err(reject("client_id host must not end with '.'"));
            }
            (domain.to_ascii_lowercase(), None)
        }
        Some(url::Host::Ipv4(v4)) => (v4.to_string(), Some(IpAddr::V4(v4))),
        Some(url::Host::Ipv6(v6)) => (format!("[{v6}]"), Some(IpAddr::V6(v6))),
        None => return Err(reject("client_id has no host")),
    };
    if url.port() == Some(0) {
        return Err(reject("client_id port 0 is not allowed"));
    }
    let port = url.port().unwrap_or(443);

    Ok(CimdClientIdUrl {
        raw: raw.to_string(),
        url,
        host,
        ip,
        port,
    })
}

/// The raw-path rules, applied to the unparsed path substring so WHATWG
/// dot-segment normalisation cannot hide a `.` / `..` segment.
fn check_raw_path(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') || path.len() <= 1 {
        return Err("client_id must carry a non-root path");
    }
    let mut any_non_empty = false;
    for segment in path[1..].split('/') {
        if segment.is_empty() {
            continue;
        }
        any_non_empty = true;
        let decoded = segment.to_ascii_lowercase().replace("%2e", ".");
        if decoded == "." || decoded == ".." {
            return Err("client_id path must not contain dot segments");
        }
    }
    if !any_non_empty {
        return Err("client_id path must contain a non-empty segment");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Display-field sanitisers
// ---------------------------------------------------------------------------

/// Sanitise a document's `client_name`: control characters stripped, trimmed,
/// truncated to [`MAX_CIMD_CLIENT_NAME_CHARS`] scalar values, re-trimmed;
/// `None` when nothing remains.
pub fn sanitize_cimd_client_name(raw: &str) -> Option<String> {
    let stripped: String = raw.chars().filter(|c| !c.is_control()).collect();
    let truncated: String = stripped
        .trim()
        .chars()
        .take(MAX_CIMD_CLIENT_NAME_CHARS)
        .collect();
    let trimmed = truncated.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Sanitise a document's `client_uri` / `logo_uri`: control characters
/// stripped, trimmed; kept only when at most [`MAX_CIMD_URL_LEN`] bytes, free
/// of interior whitespace, and an `https://` URL with a non-empty host and no
/// userinfo. Anything else is dropped to `None` — never fetched, never
/// rendered as a link.
pub fn sanitize_cimd_display_uri(raw: &str) -> Option<HttpsUrl> {
    let stripped: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = stripped.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CIMD_URL_LEN
        || trimmed.chars().any(char::is_whitespace)
        || !trimmed.starts_with("https://")
    {
        return None;
    }
    let authority_end = trimmed["https://".len()..]
        .find(['/', '?', '#'])
        .map_or(trimmed.len(), |i| i + "https://".len());
    let authority = &trimmed["https://".len()..authority_end];
    // WHATWG would read `https:///x` as host `x`; the written authority must
    // itself be non-empty.
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none_or(str::is_empty)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    HttpsUrl::parse(trimmed).ok()
}

// ---------------------------------------------------------------------------
// The validated document
// ---------------------------------------------------------------------------

/// The validated, sanitised form of a fetched OAuth 2.1 Client ID Metadata
/// Document. Constructed only by [`validate_cimd_document`], so an invalid
/// `client_id`, an empty or inadmissible `redirect_uris`, a confidential auth
/// method, or an unsanitised display field is unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMetadataDocument {
    client_id: String,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: TokenEndpointAuthMethod,
    client_name: Option<String>,
    client_uri: Option<HttpsUrl>,
    logo_uri: Option<HttpsUrl>,
    /// ASCII-lowercase `client_id` host bounded to
    /// [`MAX_CIMD_CLIENT_NAME_CHARS`]: the `client_name` fallback.
    fallback_name: String,
}

impl ClientMetadataDocument {
    /// The canonical `https://` `client_id` (equal to the fetched URL).
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Non-empty, at most [`MAX_CIMD_REDIRECT_URIS`] validated entries.
    pub fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }

    /// Always [`TokenEndpointAuthMethod::None`].
    pub fn token_endpoint_auth_method(&self) -> TokenEndpointAuthMethod {
        self.token_endpoint_auth_method
    }

    /// Sanitised display name, if the document carried a usable one.
    pub fn client_name(&self) -> Option<&str> {
        self.client_name.as_deref()
    }

    /// Sanitised `https://` homepage URL.
    pub fn client_uri(&self) -> Option<&HttpsUrl> {
        self.client_uri.as_ref()
    }

    /// Sanitised `https://` logo URL.
    pub fn logo_uri(&self) -> Option<&HttpsUrl> {
        self.logo_uri.as_ref()
    }

    /// The #82 [`ResolvedClient`] for this document: `client_name` falls
    /// back to the `client_id` URL's ASCII-lowercase host (bounded to
    /// [`MAX_CIMD_CLIENT_NAME_CHARS`]) so it is never empty.
    pub fn to_resolved_client(&self) -> ResolvedClient {
        ResolvedClient {
            client_id: self.client_id.clone(),
            client_name: self
                .client_name
                .clone()
                .unwrap_or_else(|| self.fallback_name.clone()),
            client_uri: self.client_uri.as_ref().map(|u| u.as_str().to_string()),
            logo_uri: self.logo_uri.as_ref().map(|u| u.as_str().to_string()),
            redirect_uris: self.redirect_uris.clone(),
            token_endpoint_auth_method: self.token_endpoint_auth_method,
        }
    }

    /// Consuming form of [`Self::to_resolved_client`].
    pub fn into_resolved_client(self) -> ResolvedClient {
        let client_name = self.client_name.unwrap_or(self.fallback_name);
        ResolvedClient {
            client_id: self.client_id,
            client_name,
            client_uri: self.client_uri.map(|u| u.as_str().to_string()),
            logo_uri: self.logo_uri.map(|u| u.as_str().to_string()),
            redirect_uris: self.redirect_uris,
            token_endpoint_auth_method: self.token_endpoint_auth_method,
        }
    }
}

/// The member names a metadata document is validated on; a duplicate among
/// these is `invalid_json`. Every other member is ignored.
const VALIDATED_MEMBERS: &[&str] = &[
    "client_id",
    "client_secret",
    "client_secret_expires_at",
    "token_endpoint_auth_method",
    "grant_types",
    "response_types",
    "redirect_uris",
    "client_name",
    "client_uri",
    "logo_uri",
];

/// A JSON object read member-by-member, keeping only [`VALIDATED_MEMBERS`]
/// (unknown members are skipped without allocation) and recording any
/// duplicated validated member name, which `serde_json::Value` would
/// otherwise silently collapse.
struct DocumentMembers {
    members: HashMap<&'static str, Value>,
    duplicate: Option<&'static str>,
}

impl<'de> Deserialize<'de> for DocumentMembers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MembersVisitor;

        impl<'de> Visitor<'de> for MembersVisitor {
            type Value = DocumentMembers;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a client metadata JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = HashMap::new();
                let mut duplicate = None;
                while let Some(key) = map.next_key::<String>()? {
                    match VALIDATED_MEMBERS.iter().find(|name| **name == key) {
                        Some(name) => {
                            let value: Value = map.next_value()?;
                            if members.insert(*name, value).is_some() && duplicate.is_none() {
                                duplicate = Some(*name);
                            }
                        }
                        None => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(DocumentMembers { members, duplicate })
            }
        }

        deserializer.deserialize_map(MembersVisitor)
    }
}

/// Validate fetched metadata bytes against the requested `client_id`
/// (`03-service-flows.md` → CIMD client resolution, step 7). Checks run in
/// this order, the first failure deciding the reason:
///
/// 1. `requested_client_id` passes [`validate_cimd_client_id_url`]
///    (`invalid_url`);
/// 2. a JSON object with no duplicated validated member (`invalid_json`);
/// 3. `client_id` is a string equal to `requested_client_id` verbatim
///    (`client_id_mismatch`);
/// 4. neither `client_secret` nor `client_secret_expires_at` is present, and
///    `token_endpoint_auth_method` is omitted or `"none"`
///    (`unsupported_auth_method`);
/// 5. `grant_types` / `response_types`, when present, are string arrays
///    containing `"authorization_code"` / `"code"` (`invalid_json`);
/// 6. `redirect_uris` is a non-empty array of at most
///    [`MAX_CIMD_REDIRECT_URIS`] strings, each admitted by #82's
///    [`validate_redirect_uri`] (`invalid_json` — one bad entry refuses the
///    whole document);
/// 7. `client_name`, `client_uri`, `logo_uri`, when present, are strings
///    (`invalid_json`), then sanitised.
pub fn validate_cimd_document(
    requested_client_id: &str,
    body: &[u8],
) -> Result<ClientMetadataDocument, CimdRejection> {
    let requested = validate_cimd_client_id_url(requested_client_id)?;
    let invalid_json = |rule: &str| CimdRejection::new(CimdRejectionReason::InvalidJson, rule);
    let unsupported =
        |rule: &str| CimdRejection::new(CimdRejectionReason::UnsupportedAuthMethod, rule);

    let DocumentMembers { members, duplicate } = serde_json::from_slice(body)
        .map_err(|_| invalid_json("metadata document is not a well-formed JSON object"))?;
    if let Some(name) = duplicate {
        return Err(invalid_json(&format!(
            "metadata document repeats the {name:?} member"
        )));
    }

    match members.get("client_id") {
        Some(Value::String(client_id)) if client_id == requested_client_id => {}
        Some(Value::String(_)) => {
            return Err(CimdRejection::new(
                CimdRejectionReason::ClientIdMismatch,
                "metadata client_id differs from the requested client_id",
            ))
        }
        Some(_) => {
            return Err(CimdRejection::new(
                CimdRejectionReason::ClientIdMismatch,
                "metadata client_id is not a string",
            ))
        }
        None => {
            return Err(CimdRejection::new(
                CimdRejectionReason::ClientIdMismatch,
                "metadata document has no client_id",
            ))
        }
    }

    for secret in ["client_secret", "client_secret_expires_at"] {
        if members.contains_key(secret) {
            return Err(unsupported(&format!(
                "metadata document carries {secret}; CIMD clients are public"
            )));
        }
    }
    let token_endpoint_auth_method = match members.get("token_endpoint_auth_method") {
        None => TokenEndpointAuthMethod::None,
        Some(Value::String(method)) => TokenEndpointAuthMethod::parse(method).ok_or_else(|| {
            unsupported("token_endpoint_auth_method is not \"none\"; CIMD clients are public")
        })?,
        Some(_) => return Err(unsupported("token_endpoint_auth_method is not a string")),
    };

    for (member, required) in [
        ("grant_types", "authorization_code"),
        ("response_types", "code"),
    ] {
        if let Some(value) = members.get(member) {
            let values = string_array(value)
                .ok_or_else(|| invalid_json(&format!("{member} is not an array of strings")))?;
            if !values.contains(&required) {
                return Err(invalid_json(&format!(
                    "{member} does not include {required:?}"
                )));
            }
        }
    }

    let redirect_uris = match members.get("redirect_uris") {
        None => return Err(invalid_json("metadata document has no redirect_uris")),
        Some(value) => string_array(value)
            .ok_or_else(|| invalid_json("redirect_uris is not an array of strings"))?,
    };
    if redirect_uris.is_empty() {
        return Err(invalid_json("redirect_uris is empty"));
    }
    if redirect_uris.len() > MAX_CIMD_REDIRECT_URIS {
        return Err(invalid_json("redirect_uris lists more than 32 entries"));
    }
    for (index, uri) in redirect_uris.iter().enumerate() {
        if uri.len() > MAX_CIMD_URL_LEN || validate_redirect_uri("redirect_uris", uri).is_err() {
            return Err(invalid_json(&format!(
                "redirect_uris[{index}] is not an admissible redirect URI"
            )));
        }
    }
    let redirect_uris: Vec<String> = redirect_uris.into_iter().map(str::to_string).collect();

    let display = |member: &str| -> Result<Option<&str>, CimdRejection> {
        match members.get(member) {
            None => Ok(None),
            Some(Value::String(value)) => Ok(Some(value.as_str())),
            Some(_) => Err(invalid_json(&format!("{member} is not a string"))),
        }
    };
    let client_name = display("client_name")?.and_then(sanitize_cimd_client_name);
    let client_uri = sanitized_display_uri("client_uri", display("client_uri")?);
    let logo_uri = sanitized_display_uri("logo_uri", display("logo_uri")?);

    let fallback_name: String = requested
        .host()
        .chars()
        .take(MAX_CIMD_CLIENT_NAME_CHARS)
        .collect();

    Ok(ClientMetadataDocument {
        client_id: requested_client_id.to_string(),
        redirect_uris,
        token_endpoint_auth_method,
        client_name,
        client_uri,
        logo_uri,
        fallback_name,
    })
}

fn sanitized_display_uri(field: &'static str, raw: Option<&str>) -> Option<HttpsUrl> {
    let raw = raw?;
    let sanitized = sanitize_cimd_display_uri(raw);
    if sanitized.is_none() {
        // Field name only: the value is caller-controlled.
        tracing::debug!(field, "dropped a non-conforming CIMD display URI");
    }
    sanitized
}

fn string_array(value: &Value) -> Option<Vec<&str>> {
    value
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
}

// ---------------------------------------------------------------------------
// redirect_uri matching
// ---------------------------------------------------------------------------

/// Whether `requested` matches one of a CIMD client's `registered` redirect
/// URIs (`03-service-flows.md` → CIMD client resolution, step 8).
///
/// - A `requested` value longer than [`MAX_CIMD_URL_LEN`] bytes never
///   matches. No wildcards, no prefix matching.
/// - RFC 8252 §7.3: a registered `http://127.0.0.1…` or `http://[::1]…`
///   entry matches a requested URI with the same scheme, the same IP literal
///   host, and byte-identical path and query, on any port `1..=65535` or the
///   default port (no userinfo, no fragment). `127.0.0.1` and `[::1]` are not
///   interchangeable; no other `127.0.0.0/8` address qualifies.
/// - Every other URI (`https://`, `http://localhost`, private-use schemes)
///   requires byte-for-byte equality.
pub fn match_cimd_redirect_uri(registered: &[String], requested: &str) -> bool {
    if requested.len() > MAX_CIMD_URL_LEN {
        return false;
    }
    if registered.iter().any(|entry| entry == requested) {
        return true;
    }
    let Some(requested_parts) = loopback_ip_parts(requested) else {
        return false;
    };
    registered.iter().any(|entry| {
        loopback_ip_parts(entry).is_some_and(|entry_parts| {
            entry_parts.host == requested_parts.host && entry_parts.rest == requested_parts.rest
        })
    })
}

/// The comparable parts of an `http://127.0.0.1` / `http://[::1]` URI: the
/// literal host and everything after the authority (path and query).
struct LoopbackParts<'a> {
    host: &'a str,
    rest: &'a str,
}

fn loopback_ip_parts(uri: &str) -> Option<LoopbackParts<'_>> {
    // Scheme compared case-insensitively ("same scheme" = http).
    // `get`/`split_at_checked`, not slicing: `uri` is caller-controlled and
    // a multi-byte character may straddle the prefix boundary.
    let (scheme, after) = uri.split_at_checked("http://".len())?;
    if !scheme.eq_ignore_ascii_case("http://") {
        return None;
    }
    if uri.contains('#') {
        return None;
    }
    let authority_end = after.find(['/', '?']).unwrap_or(after.len());
    let (authority, rest) = after.split_at(authority_end);
    if authority.contains('@') {
        return None;
    }
    let host = ["[::1]", "127.0.0.1"]
        .into_iter()
        .find(|literal| authority.starts_with(literal))?;
    let port = &authority[host.len()..];
    match port.strip_prefix(':') {
        None if port.is_empty() => {}
        None => return None,
        Some(digits) => {
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            match digits.parse::<u16>() {
                Ok(1..=u16::MAX) => {}
                _ => return None,
            }
        }
    }
    Some(LoopbackParts { host, rest })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT_ID: &str = "https://client.example.com/oauth/metadata.json";

    fn reason_of<T: fmt::Debug>(result: Result<T, CimdRejection>) -> CimdRejectionReason {
        result.expect_err("must be rejected").reason
    }

    fn doc(value: serde_json::Value) -> Result<ClientMetadataDocument, CimdRejection> {
        validate_cimd_document(CLIENT_ID, value.to_string().as_bytes())
    }

    fn base() -> serde_json::Value {
        serde_json::json!({
            "client_id": CLIENT_ID,
            "client_name": "Example MCP Client",
            "redirect_uris": ["http://127.0.0.1/callback", "https://client.example.com/cb"],
        })
    }

    fn with(key: &str, value: serde_json::Value) -> serde_json::Value {
        let mut v = base();
        v[key] = value;
        v
    }

    // ── reasons ─────────────────────────────────────────────────────────

    #[test]
    fn rejection_reasons_serialize_snake_case_and_match_as_str() {
        let expected = [
            "ssrf_blocked",
            "invalid_url",
            "timeout",
            "oversized",
            "fetch_failed",
            "invalid_content_type",
            "invalid_json",
            "client_id_mismatch",
            "redirect_uri_mismatch",
            "unsupported_auth_method",
        ];
        for (reason, wire) in CimdRejectionReason::ALL.iter().zip(expected) {
            assert_eq!(
                serde_json::to_value(reason).expect("ser"),
                serde_json::json!(wire)
            );
            assert_eq!(reason.as_str(), wire);
            assert_eq!(reason.to_string(), wire);
            let back: CimdRejectionReason =
                serde_json::from_value(serde_json::json!(wire)).expect("de");
            assert_eq!(back, *reason);
        }
    }

    #[test]
    fn audit_detail_bounds_and_strips_the_client_id() {
        let long = format!("https://a.example/{}\u{7}x", "p".repeat(400));
        let detail = cimd_audit_detail(CimdRejectionReason::SsrfBlocked, &long);
        assert_eq!(detail.len(), 2);
        assert_eq!(detail["reason"], "ssrf_blocked");
        let id = detail["client_id"].as_str().expect("string");
        assert_eq!(id.chars().count(), MAX_CIMD_AUDIT_CLIENT_ID_CHARS);
        assert!(!id.contains('\u{7}'));
    }

    #[test]
    fn security_event_renders_as_a_warning_cimd_fetch_rejected() {
        use crate::domain::{
            AuditEventType, AuditFailure, AuditOutcome, AuditSeverity, ClientAddr, SecurityEvent,
        };
        for reason in CimdRejectionReason::ALL {
            let event = SecurityEvent::CimdFetchRejected { reason };
            assert_eq!(event.severity(), AuditSeverity::Warning);
            assert_eq!(event.event_type(), AuditEventType::CimdFetchRejected);
            let mut audit = event.into_audit_event(
                AuditOutcome::Failure(AuditFailure::CimdFetchRejected),
                None,
                None,
                ClientAddr::Unknown,
                None,
            );
            audit.detail = cimd_audit_detail(reason, CLIENT_ID);
            let json = serde_json::to_value(&audit).expect("ser");
            assert_eq!(json["event_type"], "cimd_fetch_rejected");
            assert_eq!(json["severity"], "warning");
            assert_eq!(json["outcome"]["reason"], "cimd_fetch_rejected");
            assert_eq!(json["detail"]["reason"], reason.as_str());
            assert_eq!(json["detail"]["client_id"], CLIENT_ID);
        }
    }

    #[test]
    fn rejection_converts_into_the_typed_error() {
        let err: crate::error::Error =
            CimdRejection::new(CimdRejectionReason::Timeout, "budget expired").into();
        assert!(matches!(
            err,
            crate::error::Error::CimdRejected {
                reason: CimdRejectionReason::Timeout,
                ..
            }
        ));
        assert_eq!(
            err.client_description(),
            "client authentication or identification failed"
        );
    }

    // ── URL validation ──────────────────────────────────────────────────

    #[test]
    fn canonical_client_id_url_is_accepted() {
        let url = validate_cimd_client_id_url(CLIENT_ID).expect("valid");
        assert_eq!(url.as_str(), CLIENT_ID);
        assert_eq!(url.host(), "client.example.com");
        assert_eq!(url.port(), 443);
        assert!(url.ip_literal().is_none());
    }

    #[test]
    fn explicit_port_is_accepted_and_port_zero_rejected() {
        let url = validate_cimd_client_id_url("https://client.example.com:8443/m.json")
            .expect("explicit port is allowed");
        assert_eq!(url.port(), 8443);
        let url = validate_cimd_client_id_url("https://client.example.com:443/m.json")
            .expect("explicit default port");
        assert_eq!(url.port(), 443);
        assert_eq!(
            reason_of(validate_cimd_client_id_url(
                "https://client.example.com:0/m.json"
            )),
            CimdRejectionReason::InvalidUrl
        );
    }

    #[test]
    fn host_is_lowercased() {
        let url = validate_cimd_client_id_url("https://Client.EXAMPLE.com/m.json").expect("valid");
        assert_eq!(url.host(), "client.example.com");
        assert_eq!(url.as_str(), "https://Client.EXAMPLE.com/m.json");
    }

    #[test]
    fn every_pre_network_url_violation_is_invalid_url() {
        let over_long = format!("https://client.example.com/{}", "a".repeat(2048));
        let cases: Vec<&str> = vec![
            "",
            "http://client.example.com/m.json",
            "HTTPS://client.example.com/m.json",
            "Https://client.example.com/m.json",
            "https://client.example.com/",
            "https://client.example.com",
            "https://client.example.com///",
            "https://user:pass@client.example.com/m.json",
            "https://user@client.example.com/m.json",
            "https://client.example.com/m.json?query=1",
            "https://client.example.com/m.json?",
            "https://client.example.com/m.json#frag",
            "https://client.example.com/m.json#",
            "https://client.example.com\\m.json",
            "https://client.example.com/a\\b",
            "https://client.example.com/a/../b",
            "https://client.example.com/a/./b",
            "https://client.example.com/%2e%2e/b",
            "https://client.example.com/%2E%2E/b",
            "https://client.example.com/a/%2e/b",
            "https://client.example.com/.%2e/b",
            "https://client.example.com/%2e./b",
            "https://client.example.com/a/..",
            "https://client.example.com./m.json",
            "https://exam%70le.com/m.json",
            "https://client.example.com/m\u{1}.json",
            "https://client.example.com/m\t.json",
            "https://client.example.com/m .json",
            " https://client.example.com/m.json",
            "https://client.example.com/m.json\n",
            "https://clïent.example.com/m.json",
            "https://client.example.com/é",
            "https:///m.json",
            "https://:443/m.json",
            &over_long,
        ];
        for case in cases {
            assert_eq!(
                reason_of(validate_cimd_client_id_url(case)),
                CimdRejectionReason::InvalidUrl,
                "{case:?} must be invalid_url"
            );
        }
    }

    #[test]
    fn url_at_exactly_the_length_limit_is_accepted() {
        let prefix = "https://client.example.com/";
        let url = format!("{prefix}{}", "a".repeat(MAX_CIMD_URL_LEN - prefix.len()));
        assert_eq!(url.len(), MAX_CIMD_URL_LEN);
        validate_cimd_client_id_url(&url).expect("2048 bytes is inside the bound");
    }

    #[test]
    fn literal_ip_hosts_are_normalised_to_the_address_they_denote() {
        for (raw, ip) in [
            ("https://127.1/x", "127.0.0.1"),
            ("https://0x7f.0.0.1/x", "127.0.0.1"),
            ("https://0177.0.0.1/x", "127.0.0.1"),
            ("https://2130706433/x", "127.0.0.1"),
            ("https://[::ffff:127.0.0.1]/x", "::ffff:127.0.0.1"),
            ("https://8.8.8.8/x", "8.8.8.8"),
        ] {
            let url = validate_cimd_client_id_url(raw).expect("syntactically valid");
            assert_eq!(
                url.ip_literal(),
                Some(ip.parse::<IpAddr>().expect("ip")),
                "{raw}"
            );
        }
    }

    // ── document validation ─────────────────────────────────────────────

    #[test]
    fn valid_document_is_accepted_and_maps_to_resolved_client() {
        let doc = doc(base()).expect("valid");
        assert_eq!(doc.client_id(), CLIENT_ID);
        assert_eq!(doc.redirect_uris().len(), 2);
        assert_eq!(
            doc.token_endpoint_auth_method(),
            TokenEndpointAuthMethod::None
        );
        let resolved = doc.clone().into_resolved_client();
        assert_eq!(resolved, doc.to_resolved_client());
        assert_eq!(resolved.client_name, "Example MCP Client");
        assert_eq!(resolved.client_id, CLIENT_ID);
        assert_eq!(
            resolved.token_endpoint_auth_method,
            TokenEndpointAuthMethod::None
        );
    }

    #[test]
    fn client_id_missing_non_string_or_mismatched_is_client_id_mismatch() {
        let mut missing = base();
        missing.as_object_mut().expect("object").remove("client_id");
        for value in [
            missing,
            with("client_id", serde_json::json!(42)),
            with("client_id", serde_json::json!(null)),
            with(
                "client_id",
                serde_json::json!("https://client.example.com/other.json"),
            ),
            with(
                "client_id",
                serde_json::json!("https://client.example.com/oauth/metadata.json/"),
            ),
            with(
                "client_id",
                serde_json::json!("https://CLIENT.example.com/oauth/metadata.json"),
            ),
        ] {
            assert_eq!(reason_of(doc(value)), CimdRejectionReason::ClientIdMismatch);
        }
    }

    #[test]
    fn invalid_requested_client_id_is_invalid_url() {
        assert_eq!(
            reason_of(validate_cimd_document(
                "http://client.example.com/m.json",
                br#"{"client_id":"http://client.example.com/m.json","redirect_uris":["https://a.example/cb"]}"#
            )),
            CimdRejectionReason::InvalidUrl
        );
    }

    #[test]
    fn confidential_auth_methods_and_secrets_are_unsupported() {
        for method in [
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
            "client_secret_jwt",
            "None",
            "",
        ] {
            assert_eq!(
                reason_of(doc(with(
                    "token_endpoint_auth_method",
                    serde_json::json!(method)
                ))),
                CimdRejectionReason::UnsupportedAuthMethod,
                "{method:?}"
            );
        }
        assert_eq!(
            reason_of(doc(with(
                "token_endpoint_auth_method",
                serde_json::json!(1)
            ))),
            CimdRejectionReason::UnsupportedAuthMethod
        );
        for (member, value) in [
            ("client_secret", serde_json::json!("s3cr3t")),
            ("client_secret", serde_json::json!(null)),
            ("client_secret_expires_at", serde_json::json!(0)),
        ] {
            assert_eq!(
                reason_of(doc(with(member, value))),
                CimdRejectionReason::UnsupportedAuthMethod,
                "{member}"
            );
        }
        // A secret is refused even alongside "none".
        let mut v = with("token_endpoint_auth_method", serde_json::json!("none"));
        v["client_secret"] = serde_json::json!("x");
        assert_eq!(
            reason_of(doc(v)),
            CimdRejectionReason::UnsupportedAuthMethod
        );
    }

    #[test]
    fn omitted_and_none_auth_methods_are_accepted() {
        doc(base()).expect("omitted is public");
        let d = doc(with(
            "token_endpoint_auth_method",
            serde_json::json!("none"),
        ))
        .expect("none accepted");
        assert_eq!(
            d.token_endpoint_auth_method(),
            TokenEndpointAuthMethod::None
        );
    }

    #[test]
    fn malformed_json_and_non_objects_are_invalid_json() {
        for body in [
            &b""[..],
            b"not json",
            b"[]",
            b"\"string\"",
            b"null",
            b"{\"client_id\":",
            b"{} trailing",
            b"\xff\xfe",
        ] {
            assert_eq!(
                reason_of(validate_cimd_document(CLIENT_ID, body)),
                CimdRejectionReason::InvalidJson,
                "{body:?}"
            );
        }
    }

    #[test]
    fn duplicated_validated_member_is_invalid_json_but_unknown_duplicates_are_ignored() {
        let body = format!(
            r#"{{"client_id":"{CLIENT_ID}","client_id":"{CLIENT_ID}","redirect_uris":["https://a.example/cb"]}}"#
        );
        assert_eq!(
            reason_of(validate_cimd_document(CLIENT_ID, body.as_bytes())),
            CimdRejectionReason::InvalidJson
        );
        let body = format!(
            r#"{{"client_id":"{CLIENT_ID}","redirect_uris":["https://a.example/cb"],"x":1,"x":2,"jwks":{{"keys":[]}}}}"#
        );
        validate_cimd_document(CLIENT_ID, body.as_bytes()).expect("unknown members are ignored");
    }

    #[test]
    fn redirect_uris_must_be_a_non_empty_bounded_array_of_admissible_uris() {
        let mut missing = base();
        missing
            .as_object_mut()
            .expect("object")
            .remove("redirect_uris");
        let too_many: Vec<String> = (0..33)
            .map(|i| format!("https://client.example.com/cb{i}"))
            .collect();
        let long_entry = format!("https://client.example.com/{}", "a".repeat(2048));
        for value in [
            missing,
            with("redirect_uris", serde_json::json!([])),
            with("redirect_uris", serde_json::json!("https://a.example/cb")),
            with("redirect_uris", serde_json::json!([1])),
            with("redirect_uris", serde_json::json!(too_many)),
            with("redirect_uris", serde_json::json!([long_entry])),
            with(
                "redirect_uris",
                serde_json::json!(["https://a.example/cb", "JavaScript:alert(1)"]),
            ),
            with(
                "redirect_uris",
                serde_json::json!(["https://a.example/cb", "http://example.com/cb"]),
            ),
            with(
                "redirect_uris",
                serde_json::json!(["https://a.example/cb#f"]),
            ),
            with("redirect_uris", serde_json::json!(["data:text/html,x"])),
            with(
                "redirect_uris",
                serde_json::json!(["https://u@a.example/cb"]),
            ),
        ] {
            assert_eq!(
                reason_of(doc(value.clone())),
                CimdRejectionReason::InvalidJson,
                "{value}"
            );
        }
        let max: Vec<String> = (0..32)
            .map(|i| format!("https://client.example.com/cb{i}"))
            .collect();
        doc(with("redirect_uris", serde_json::json!(max))).expect("32 entries fit");
        doc(with(
            "redirect_uris",
            serde_json::json!([
                "http://localhost:3000/cb",
                "http://[::1]/cb",
                "com.example.app:/oauth"
            ]),
        ))
        .expect("loopback and private-use schemes are admitted");
    }

    #[test]
    fn grant_and_response_types_must_include_the_code_flow_when_present() {
        doc(with(
            "grant_types",
            serde_json::json!(["authorization_code", "refresh_token"]),
        ))
        .expect("authorization_code present");
        doc(with("response_types", serde_json::json!(["code"]))).expect("code present");
        for (member, value) in [
            ("grant_types", serde_json::json!(["client_credentials"])),
            ("grant_types", serde_json::json!("authorization_code")),
            ("grant_types", serde_json::json!([1])),
            ("response_types", serde_json::json!(["token"])),
            ("response_types", serde_json::json!([])),
        ] {
            assert_eq!(
                reason_of(doc(with(member, value))),
                CimdRejectionReason::InvalidJson,
                "{member}"
            );
        }
    }

    #[test]
    fn non_string_display_fields_are_invalid_json() {
        for member in ["client_name", "client_uri", "logo_uri"] {
            for value in [
                serde_json::json!(1),
                serde_json::json!({}),
                serde_json::json!(null),
            ] {
                assert_eq!(
                    reason_of(doc(with(member, value))),
                    CimdRejectionReason::InvalidJson,
                    "{member}"
                );
            }
        }
    }

    #[test]
    fn omitted_client_name_falls_back_to_the_lowercase_client_id_host() {
        let client_id = "https://MCP.Example.COM:8443/client.json";
        let body = serde_json::json!({
            "client_id": client_id,
            "redirect_uris": ["https://mcp.example.com/cb"],
        });
        let d = validate_cimd_document(client_id, body.to_string().as_bytes()).expect("valid");
        assert_eq!(d.client_name(), None);
        assert_eq!(d.to_resolved_client().client_name, "mcp.example.com");
        assert_eq!(d.into_resolved_client().client_name, "mcp.example.com");

        // An empty-after-sanitisation name also falls back.
        let d = doc(with("client_name", serde_json::json!(" \u{7}\t "))).expect("valid");
        assert_eq!(d.to_resolved_client().client_name, "client.example.com");
    }

    #[test]
    fn client_name_is_stripped_trimmed_and_truncated() {
        let d = doc(with(
            "client_name",
            serde_json::json!("  Evil\u{0}\u{1b}[31m App\u{7f}  "),
        ))
        .expect("valid");
        assert_eq!(d.client_name(), Some("Evil[31m App"));

        let long = "x".repeat(500);
        let d = doc(with("client_name", serde_json::json!(long))).expect("valid");
        assert_eq!(d.client_name().map(|n| n.chars().count()), Some(120));

        assert_eq!(
            sanitize_cimd_client_name(&format!("{}   y", "a".repeat(118))),
            Some("a".repeat(118)),
            "truncation exposing trailing whitespace is re-trimmed"
        );
        assert_eq!(sanitize_cimd_client_name("\u{1}\u{2}"), None);
    }

    #[test]
    fn display_uris_are_sanitised_or_dropped() {
        let d = doc({
            let mut v = base();
            v["client_uri"] = serde_json::json!("  https://client.example.com/\u{7}  ");
            v["logo_uri"] = serde_json::json!("javascript:alert(1)");
            v
        })
        .expect("valid");
        assert_eq!(
            d.client_uri().map(HttpsUrl::as_str),
            Some("https://client.example.com/")
        );
        assert_eq!(d.logo_uri(), None);

        for bad in [
            "javascript:alert(1)",
            "data:image/png;base64,AAAA",
            "http://client.example.com/logo.png",
            "HTTPS://client.example.com/logo.png",
            "https://user:pw@client.example.com/logo.png",
            "https://",
            "https:///x",
            "https://client.example.com/a b",
            "",
        ] {
            assert!(sanitize_cimd_display_uri(bad).is_none(), "{bad:?}");
        }
        let long = format!("https://client.example.com/{}", "a".repeat(2048));
        assert!(sanitize_cimd_display_uri(&long).is_none());
        assert!(sanitize_cimd_display_uri("https://cdn.example.com/logo.png?v=2").is_some());

        let resolved = doc({
            let mut v = base();
            v["client_uri"] = serde_json::json!("https://client.example.com");
            v["logo_uri"] = serde_json::json!("data:x");
            v
        })
        .expect("valid")
        .into_resolved_client();
        assert_eq!(
            resolved.client_uri.as_deref(),
            Some("https://client.example.com")
        );
        assert_eq!(resolved.logo_uri, None);
    }

    // ── redirect matching ───────────────────────────────────────────────

    fn reg(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|e| e.to_string()).collect()
    }

    #[test]
    fn loopback_ip_literals_match_on_any_port() {
        let r = reg(&["http://127.0.0.1/cb", "http://[::1]/cb"]);
        assert!(match_cimd_redirect_uri(&r, "http://127.0.0.1:54321/cb"));
        assert!(match_cimd_redirect_uri(&r, "http://127.0.0.1/cb"));
        assert!(match_cimd_redirect_uri(&r, "http://127.0.0.1:65535/cb"));
        assert!(match_cimd_redirect_uri(&r, "http://[::1]:54321/cb"));
        assert!(match_cimd_redirect_uri(&r, "http://[::1]/cb"));

        let r = reg(&["http://127.0.0.1:8765/cb?x=1"]);
        assert!(match_cimd_redirect_uri(&r, "http://127.0.0.1:1/cb?x=1"));
        assert!(match_cimd_redirect_uri(&r, "http://127.0.0.1/cb?x=1"));
        assert!(!match_cimd_redirect_uri(&r, "http://127.0.0.1:1/cb?x=2"));
        assert!(!match_cimd_redirect_uri(&r, "http://127.0.0.1:1/cb"));
    }

    #[test]
    fn loopback_flexibility_keeps_host_path_and_shape_exact() {
        let r = reg(&["http://127.0.0.1/cb"]);
        for near_miss in [
            "http://[::1]:54321/cb",
            "http://127.0.0.2:54321/cb",
            "http://localhost:54321/cb",
            "http://127.0.0.1:54321/cb/",
            "http://127.0.0.1:54321/CB",
            "http://127.0.0.1:54321/cb#frag",
            "http://user@127.0.0.1:54321/cb",
            "http://127.0.0.1:0/cb",
            "http://127.0.0.1:65536/cb",
            "http://127.0.0.1:/cb",
            "http://127.0.0.1:+80/cb",
            "http://127.0.0.1.evil.example/cb",
            "https://127.0.0.1:54321/cb",
            "http://127.1:54321/cb",
        ] {
            assert!(
                !match_cimd_redirect_uri(&r, near_miss),
                "{near_miss:?} must not match"
            );
        }
        let r = reg(&["http://[::1]/cb"]);
        assert!(!match_cimd_redirect_uri(&r, "http://127.0.0.1:54321/cb"));
        assert!(!match_cimd_redirect_uri(
            &r,
            "http://[0:0:0:0:0:0:0:1]:5/cb"
        ));
    }

    #[test]
    fn localhost_https_and_custom_schemes_require_exact_equality() {
        let r = reg(&[
            "http://localhost:3000/cb",
            "https://client.example.com/cb",
            "com.example.app:/oauth",
        ]);
        assert!(match_cimd_redirect_uri(&r, "http://localhost:3000/cb"));
        assert!(!match_cimd_redirect_uri(&r, "http://localhost:3001/cb"));
        assert!(!match_cimd_redirect_uri(&r, "http://localhost/cb"));
        assert!(match_cimd_redirect_uri(&r, "https://client.example.com/cb"));
        assert!(!match_cimd_redirect_uri(
            &r,
            "https://client.example.com:443/cb"
        ));
        assert!(!match_cimd_redirect_uri(
            &r,
            "https://client.example.com/cb/x"
        ));
        assert!(!match_cimd_redirect_uri(&r, "https://client.example.com/c"));
        assert!(match_cimd_redirect_uri(&r, "com.example.app:/oauth"));
        assert!(!match_cimd_redirect_uri(&r, "com.example.app:/oauth2"));
        assert!(!match_cimd_redirect_uri(&r, "http://example.com/cb"));
    }

    #[test]
    fn over_long_requested_uri_never_matches() {
        let long = format!("https://client.example.com/{}", "a".repeat(2048));
        let r = vec![long.clone()];
        assert!(!match_cimd_redirect_uri(&r, &long));
        assert!(!match_cimd_redirect_uri(
            &[],
            "https://client.example.com/cb"
        ));
    }

    /// `redirect_uri` is caller-controlled UTF-8: a multi-byte character
    /// straddling the `http://` prefix boundary must not panic the slice.
    #[test]
    fn non_ascii_requested_uri_never_matches_and_never_panics() {
        let r = reg(&["http://127.0.0.1/cb"]);
        for requested in [
            "http:/\u{e9}127.0.0.1/cb",
            "http:\u{20ac}/127.0.0.1/cb",
            "\u{1f600}\u{1f600}127.0.0.1/cb",
            "http://127.0.0.1/c\u{e9}",
        ] {
            assert!(!match_cimd_redirect_uri(&r, requested), "{requested}");
        }
    }
}
