use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

use crate::domain::AuditSeverity;
use crate::error::Error;
use crate::secret::Secret;

/// Longest received value an adapter-selection error repeats back. Adapter names
/// are short identifiers; anything longer, or containing other characters, is
/// more likely a misplaced secret (a `${DATABASE_URL}` expanded into the wrong
/// key, say) than a misspelt adapter, so it is described rather than printed.
const SHOWN_VALUE_LEN_MAX: usize = 32;

/// The received value as an adapter-selection error may show it: quoted when it
/// looks like an adapter name, otherwise only its length.
fn shown_value(value: &str) -> String {
    let looks_like_a_name = value.len() <= SHOWN_VALUE_LEN_MAX
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if looks_like_a_name {
        format!("{value:?}")
    } else {
        format!("a {}-byte value (not shown)", value.len())
    }
}

/// What a `Debug` rendering shows in place of a secret.
const REDACTED: &str = "<redacted>";

/// A URL as an error may quote it. Credentials written before the host
/// (`user:password@`) and the query string are replaced, because either can
/// carry a secret even where the URL itself is not one; the scheme, host and
/// path are shown so the operator can find the setting.
///
/// The value is not known to be a well-formed URL (the error is often that it
/// is not), so the split is deliberately loose: a scheme is skipped together
/// with however many slashes follow it, and a value without one is treated as
/// starting at its authority.
pub fn shown_url(value: &str) -> String {
    const CREDENTIALS: &str = "(credentials not shown)@";
    const QUERY: &str = "?(query not shown)";

    let scheme_len = value
        .find(':')
        .filter(|&colon| {
            let scheme = &value[..colon];
            scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                && value[colon + 1..].starts_with('/')
        })
        .map_or(0, |colon| {
            let slashes = value[colon + 1..]
                .bytes()
                .take_while(|&b| b == b'/')
                .count();
            colon + 1 + slashes
        });
    let rest = &value[scheme_len..];
    let authority_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, after) = rest.split_at(authority_len);

    let mut shown = String::from(&value[..scheme_len]);
    match authority.rfind('@') {
        Some(at) => {
            shown.push_str(CREDENTIALS);
            shown.push_str(&authority[at + 1..]);
        }
        None => shown.push_str(authority),
    }
    match after.find('?') {
        Some(query) => {
            shown.push_str(&after[..query]);
            shown.push_str(QUERY);
        }
        None => shown.push_str(after),
    }
    format!("{shown:?}")
}

/// Render accepted values as `"a", "b", "c"` for error messages.
fn quoted_list<'a>(values: impl Iterator<Item = &'a str>) -> String {
    values
        .map(|value| format!("{value:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Declares a closed adapter-selection domain: the enum, the spelling of each
/// variant in config, and `ALL`, the one list that parsing, error messages and
/// documentation tests derive from. `as_str` is an exhaustive match over the
/// same variant list `ALL` is built from, so the two cannot drift apart.
macro_rules! adapter_domain {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$variant_meta:meta])* $variant:ident => $spelling:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $vis enum $name {
            $( $(#[$variant_meta])* $variant ),+
        }

        impl $name {
            /// Every accepted value, in the order error messages list them.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $spelling),+
                }
            }

            /// The accepted values rendered as `"a", "b"` for messages.
            pub fn accepted() -> String {
                quoted_list(Self::ALL.iter().map(Self::as_str))
            }

            fn parse_field(field: &str, value: String) -> Result<Self, Error> {
                Self::ALL
                    .iter()
                    .copied()
                    .find(|candidate| candidate.as_str() == value)
                    .ok_or_else(|| Error::ConfigError {
                        detail: format!(
                            "{field}: {} is not an accepted value; expected one of {}",
                            shown_value(&value),
                            Self::accepted()
                        ),
                    })
            }
        }
    };
}

/// Top-level serde boundary for configuration, matching the TOML structure.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawConfig {
    pub server: RawServerConfig,
    pub registration: RawRegistrationConfig,
    pub session: RawSessionConfig,
    pub token: RawTokenConfig,
    pub grants: RawGrantsConfig,
    pub audit: RawAuditConfig,
    pub key_manager: RawKeyManagerConfig,
    pub repository: RawRepositoryConfig,
    #[serde(default)]
    pub session_repository: RawSessionRepositoryConfig,
    pub rate_limit: RawRateLimitConfig,
    pub user_sync: RawUserSyncConfig,
    pub telemetry: RawTelemetryConfig,
    pub internal_api: RawInternalApiConfig,
    #[serde(default)]
    pub oauth21: RawOAuth21Config,
    #[serde(default)]
    pub providers: HashMap<String, RawProviderConfig>,
}

#[derive(Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub registration: RegistrationConfig,
    pub session: SessionConfig,
    pub token: TokenConfig,
    pub grants: GrantsConfig,
    pub audit: AuditConfig,
    pub key_manager: KeyManagerConfig,
    pub repository: RepositoryConfig,
    pub session_repository: SessionRepositoryConfig,
    pub rate_limit: RateLimitConfig,
    pub user_sync: UserSyncConfig,
    pub telemetry: TelemetryConfig,
    pub internal_api: InternalApiConfig,
    pub oauth21: OAuth21Config,
    pub providers: HashMap<String, ProviderConfig>,
    /// What the loader noticed that does not stop the service but is likely
    /// not what the operator meant. `Config::resolve` leaves it empty; the
    /// loaders in `crates/server/src/bootstrap.rs` fill it. `config check`
    /// prints each one and `build_service` logs each one once at start-up.
    pub load_warnings: Vec<ConfigWarning>,
}

/// The resolved settings, as `config check` prints them. `load_warnings` is
/// left out: it describes the sources the config was read from, not a
/// setting, and is reported on its own.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            server,
            registration,
            session,
            token,
            grants,
            audit,
            key_manager,
            repository,
            session_repository,
            rate_limit,
            user_sync,
            telemetry,
            internal_api,
            oauth21,
            providers,
            load_warnings: _,
        } = self;
        f.debug_struct("Config")
            .field("server", server)
            .field("registration", registration)
            .field("session", session)
            .field("token", token)
            .field("grants", grants)
            .field("audit", audit)
            .field("key_manager", key_manager)
            .field("repository", repository)
            .field("session_repository", session_repository)
            .field("rate_limit", rate_limit)
            .field("user_sync", user_sync)
            .field("telemetry", telemetry)
            .field("internal_api", internal_api)
            .field("oauth21", oauth21)
            .field("providers", providers)
            .finish()
    }
}

/// A load-time finding that is reported but does not refuse the config. It
/// names keys and files, never a configured value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigWarning {
    /// `OIDC_EXCHANGE_ENV` names an overlay file that does not exist, so no
    /// overlay was loaded. Not an error: some deployments set the variable
    /// only as a label and configure through environment variables.
    MissingOverlay {
        /// The value of `OIDC_EXCHANGE_ENV`.
        env: String,
        /// The file that was looked for.
        path: String,
    },
    /// A key that no setting reads, so it has no effect: usually a misspelt
    /// key or section.
    UnknownKey {
        /// The key's full path, such as `repository.adaptor`.
        path: String,
        /// Where it was set: `config file <path>`, `the supplied config TOML`,
        /// or `the OIDC_EXCHANGE__… environment variable`.
        source: String,
    },
}

impl std::fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingOverlay { env, path } => write!(
                f,
                "OIDC_EXCHANGE_ENV is {env:?} but the overlay file {path} does not exist, so \
                 no overlay was loaded"
            ),
            Self::UnknownKey { path, source } => write!(
                f,
                "{path} is not a setting this version reads, so it has no effect; check its \
                 spelling and the table it is in (set by {source})"
            ),
        }
    }
}

impl Config {
    pub fn test_default() -> Self {
        Self::resolve(
            toml::from_str(include_str!("../../../config/default.toml"))
                .expect("default test config is valid"),
        )
        .expect("default test config resolves")
    }

    pub fn resolve(raw: RawConfig) -> Result<Self, Error> {
        let server = ServerConfig::resolve(raw.server)?;
        let registration = RegistrationConfig::resolve(raw.registration)?;
        let session = SessionConfig::resolve(raw.session)?;
        let token = TokenConfig::resolve(raw.token)?;
        let grants = GrantsConfig::resolve(raw.grants)?;
        let audit = AuditConfig::resolve(raw.audit)?;
        let key_manager = KeyManagerConfig::resolve(raw.key_manager)?;
        let repository = RepositoryConfig::resolve(raw.repository)?;
        let session_repository = SessionRepositoryConfig::resolve(raw.session_repository)?;
        let rate_limit = RateLimitConfig::resolve(raw.rate_limit)?;
        let user_sync = UserSyncConfig::resolve(raw.user_sync)?;
        let telemetry = TelemetryConfig::resolve(raw.telemetry)?;
        let internal_api = InternalApiConfig::resolve(raw.internal_api)?;
        let oauth21 = OAuth21Config::resolve(raw.oauth21, &server.issuer)?;
        let providers = raw
            .providers
            .into_iter()
            .map(|(provider_id, raw_provider)| {
                ProviderConfig::resolve(provider_id, raw_provider)
                    .map(|provider| (provider.provider_id.clone(), provider))
            })
            .collect::<Result<HashMap<_, _>, _>>()?;

        let config = Self {
            server,
            registration,
            session,
            token,
            grants,
            audit,
            key_manager,
            repository,
            session_repository,
            rate_limit,
            user_sync,
            telemetry,
            internal_api,
            oauth21,
            providers,
            load_warnings: Vec::new(),
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), Error> {
        // Reserved protocol claim names are refused at startup: a template
        // claim keyed by a reserved name would be silently dropped at token
        // build, so the misconfiguration surfaces at load instead.
        if let Some(custom_claims) = &self.token.custom_claims {
            // Sorted so the reported offender is deterministic when several
            // reserved keys are configured.
            let mut keys: Vec<&String> = custom_claims.keys().collect();
            keys.sort();
            for key in keys {
                if crate::service::claims::is_reserved_claim(key) {
                    return Err(Error::ConfigError {
                        detail: format!(
                            "token.custom_claims key {key:?} is a reserved protocol claim \
                             name and cannot be used as a custom claim"
                        ),
                    });
                }
            }
        }

        self.validate_resource_audiences()?;

        if self.oauth21.enabled {
            self.validate_oauth21_server()?;
        }
        self.validate_cimd()?;

        // When the internal API will be served, the whole `[internal_api]`
        // contract applies: a non-empty mechanism list and per-mechanism
        // requirements (the shared secret's length floor; a real key manager
        // for operator tokens). See `06-configuration.md` → Validation at load.
        let internal_api_served = matches!(self.server.role, ServerRole::Admin | ServerRole::All)
            && self.internal_api.enabled;
        if internal_api_served {
            self.validate_internal_api()?;
        }

        if internal_api_served && self.internal_api.shared_secret_is_only_mechanism() {
            tracing::warn!(
                mechanisms = ?self.internal_api.auth_methods,
                "shared_secret is the only enabled internal-API authentication mechanism; \
                 it authenticates requests without identifying anyone - migrate to \
                 operator_token or mtls for attributed admin actions"
            );
        }

        // The mtls mechanism trusts a header asserted by whatever terminates
        // TLS in front of the admin listener. On the default loopback bind
        // that trust is anchored by reachability; published on a routable
        // interface it becomes a silent identity-spoofing surface unless the
        // trusted proxy both sets and strips the header. Warn so the
        // deployment cannot enable the pairing unknowingly.
        if internal_api_served
            && self.internal_api.uses_mtls()
            && !admin_listener_is_loopback(&self.internal_api.host)
        {
            tracing::warn!(
                host = %self.internal_api.host,
                port = self.internal_api.port,
                subject_header = %self.internal_api.mtls_subject_header(),
                "the mtls mechanism trusts the client-certificate subject header on an \
                 admin listener bound beyond loopback; any host that can reach this \
                 listener and set the header authenticates as anyone - ensure your \
                 TLS-terminating proxy overwrites the header on every request and the \
                 listener is otherwise unreachable"
            );
        }

        // Only role = "all" binds both sockets, so only that role can collide.
        // Under role = "admin" the public socket is never bound (same values
        // are harmless), and under any other role the admin listener is not
        // bound at all.
        let binds_both_listeners = self.server.role == ServerRole::All && self.internal_api.enabled;
        if binds_both_listeners
            && listeners_collide(
                &self.server.host,
                self.server.port,
                &self.internal_api.host,
                self.internal_api.port,
            )
        {
            return Err(Error::ConfigError {
                detail: format!(
                    "internal_api listener {}:{} collides with the public listener {}:{}; \
                     role = \"all\" binds two distinct sockets and they must not share one",
                    self.internal_api.host,
                    self.internal_api.port,
                    self.server.host,
                    self.server.port
                ),
            });
        }

        Ok(())
    }

    /// Resource audience uniqueness: every `[oauth21.resources.<name>].uri` is
    /// distinct from every other resource's and from `token.audience`, so a
    /// family bound to one audience can never mint for another. (The
    /// `internal_api.token_audience` collision is checked in
    /// [`Self::validate_internal_api`], where `operator_token` is known to be
    /// served.)
    fn validate_resource_audiences(&self) -> Result<(), Error> {
        let mut seen: HashMap<&str, &str> = HashMap::new();
        for (name, resource) in &self.oauth21.resources {
            let uri = resource.uri.as_str();
            if let Some(other) = seen.insert(uri, name.as_str()) {
                return Err(Error::ConfigError {
                    detail: format!(
                        "oauth21.resources.{name}.uri ({uri:?}) duplicates \
                         oauth21.resources.{other}.uri: every resource audience must be unique"
                    ),
                });
            }
            if uri == self.token.audience.as_str() {
                return Err(Error::ConfigError {
                    detail: format!(
                        "oauth21.resources.{name}.uri ({uri:?}) must differ from token.audience: \
                         first-party and OAuth client sessions must never share an audience"
                    ),
                });
            }
        }
        Ok(())
    }

    /// OAuth 2.1 server completeness, run only when `oauth21.enabled = true`:
    /// the required fields are present; `upstream_provider` names a
    /// configured `adapter = "oidc"` provider; the effective issuer carries no
    /// query or fragment (RFC 8414 §2 — `oauth21.issuer` is checked at field
    /// level, this covers the `server.issuer` fallback); at least one
    /// resource is configured; every static `client_id` is distinct; and
    /// `token.refresh_rotation` is on (public clients must rotate).
    /// (The `consent_url`-derived cookie path is validated during
    /// [`OAuth21Config::resolve`], and per-client `redirect_uris` rules at
    /// field level.)
    fn validate_oauth21_server(&self) -> Result<(), Error> {
        let oauth21 = &self.oauth21;
        let missing = |field: &str| Error::ConfigError {
            detail: format!("oauth21.{field} is required when oauth21.enabled = true"),
        };
        let upstream_provider = oauth21
            .upstream_provider
            .as_deref()
            .ok_or_else(|| missing("upstream_provider"))?;
        if oauth21.upstream_redirect_uri.is_none() {
            return Err(missing("upstream_redirect_uri"));
        }
        if oauth21.consent_url.is_none() {
            return Err(missing("consent_url"));
        }
        // Every OAuth 2.1 client is a public client, whose refresh tokens
        // must rotate (OAuth 2.1 §4.3.1). The rotation switch is global, so
        // the two cannot be combined.
        if !self.token.refresh_rotation {
            return Err(Error::ConfigError {
                detail: "token.refresh_rotation = false cannot be combined with \
                         oauth21.enabled = true: OAuth 2.1 public clients require \
                         refresh-token rotation (OAuth 2.1 §4.3.1)"
                    .to_string(),
            });
        }
        match self.providers.get(upstream_provider) {
            Some(provider) if provider.adapter == IdentityProviderAdapter::Oidc => {}
            Some(provider) => {
                return Err(Error::ConfigError {
                    detail: format!(
                        "oauth21.upstream_provider {upstream_provider:?} must name a provider \
                         with adapter = \"oidc\" (got {:?}): the browser redirect flow needs a \
                         GET /callback-compatible authorization endpoint",
                        provider.adapter.as_str()
                    ),
                });
            }
            None => {
                return Err(Error::ConfigError {
                    detail: format!(
                        "oauth21.upstream_provider {upstream_provider:?} does not name a \
                         configured [providers.<name>] block"
                    ),
                });
            }
        }
        if oauth21.issuer.is_none() {
            let server_issuer = self.server.issuer.as_str();
            if server_issuer.contains('?') || server_issuer.contains('#') {
                return Err(Error::ConfigError {
                    detail: format!(
                        "server.issuer ({server_issuer:?}) is the effective OAuth 2.1 issuer \
                         and must carry no query or fragment (RFC 8414 §2); set oauth21.issuer \
                         or fix server.issuer"
                    ),
                });
            }
        }
        if oauth21.resources.is_empty() {
            return Err(Error::ConfigError {
                detail: "oauth21.resources must configure at least one \
                         [oauth21.resources.<name>] when oauth21.enabled = true"
                    .to_string(),
            });
        }
        let mut seen: HashMap<&str, &str> = HashMap::new();
        for (name, client) in &oauth21.clients {
            if let Some(other) = seen.insert(client.client_id.as_str(), name.as_str()) {
                return Err(Error::ConfigError {
                    detail: format!(
                        "oauth21.clients.{name}.client_id ({:?}) duplicates \
                         oauth21.clients.{other}.client_id: every client_id must be unique",
                        client.client_id
                    ),
                });
            }
        }
        Ok(())
    }

    /// CIMD cross-field checks, run only when `oauth21.cimd.enabled = true`:
    /// CIMD requires the OAuth 2.1 server (`oauth21.enabled = true`), and the
    /// whole outbound metadata fetch budget (`timeout_ms`) must fit inside
    /// `server.request_timeout`. A disabled `[oauth21.cimd]` is never
    /// cross-checked, so short request timeouts stay valid by default.
    fn validate_cimd(&self) -> Result<(), Error> {
        let cimd = &self.oauth21.cimd;
        if !cimd.enabled {
            return Ok(());
        }
        if !self.oauth21.enabled {
            return Err(Error::ConfigError {
                detail: "oauth21.cimd.enabled = true requires oauth21.enabled = true".to_string(),
            });
        }
        if cimd.timeout > self.server.request_timeout {
            return Err(Error::ConfigError {
                detail: format!(
                    "oauth21.cimd.timeout_ms ({}ms) must not exceed server.request_timeout \
                     ({}ms) when oauth21.cimd.enabled = true",
                    cimd.timeout.as_millis(),
                    self.server.request_timeout.as_millis()
                ),
            });
        }
        Ok(())
    }

    /// Validate the `[internal_api]` section whenever the role binds the admin
    /// listener and `internal_api.enabled = true` — i.e. exactly when a
    /// rejected credential would otherwise be discovered at request time.
    fn validate_internal_api(&self) -> Result<(), Error> {
        if self.internal_api.auth_methods.is_empty() {
            return Err(Error::ConfigError {
                detail: "internal_api.auth_methods must be non-empty when the internal API \
                         is served"
                    .to_string(),
            });
        }

        if self.internal_api.uses_shared_secret() {
            let secret_len = self
                .internal_api
                .shared_secret
                .as_ref()
                .map(|secret| secret.expose().len())
                .unwrap_or(0);
            if secret_len < MIN_SHARED_SECRET_BYTES {
                // Only the length is reported, never the value.
                return Err(Error::ConfigError {
                    detail: format!(
                        "internal_api.shared_secret must be at least {MIN_SHARED_SECRET_BYTES} \
                         bytes while the shared_secret mechanism is enabled (got {secret_len} bytes)"
                    ),
                });
            }
        }

        if self.internal_api.uses_operator_token() {
            // The typed `server.issuer` is non-empty by construction; what can
            // still be wrong is the key manager: operator tokens are verified
            // against this service's own keys, so a keyless process cannot
            // serve the mechanism.
            if self.key_manager.adapter.is_none() {
                return Err(Error::ConfigError {
                    detail: format!(
                        "key_manager.adapter is not set, so nothing can serve the \
                         operator_token mechanism: token verification requires a real key \
                         manager; set key_manager.adapter to one of {}",
                        KeyManagerAdapter::accepted()
                    ),
                });
            }
            if self.internal_api.token_audience.trim().is_empty() {
                return Err(Error::ConfigError {
                    detail: "internal_api.token_audience must be non-empty while the \
                             operator_token mechanism is enabled"
                        .to_string(),
                });
            }
            if self.internal_api.required_claim.trim().is_empty() {
                return Err(Error::ConfigError {
                    detail: "internal_api.required_claim must be non-empty while the \
                             operator_token mechanism is enabled"
                        .to_string(),
                });
            }
            if self.internal_api.required_value.trim().is_empty() {
                // An empty (or blank) required value would gate nothing: any
                // token whose claim equals the empty string — i.e. no real
                // credential property at all — would authenticate.
                return Err(Error::ConfigError {
                    detail: "internal_api.required_value must be non-empty while the \
                             operator_token mechanism is enabled"
                        .to_string(),
                });
            }
            if self.token.audience.as_ref() == self.internal_api.token_audience {
                // The internal audience is the one structural replay defense
                // between user access tokens and operator credentials, which
                // share this service's issuer and key manager. Defaults
                // differ, so equality can only arise through deliberate
                // misconfiguration — refuse it at load.
                return Err(Error::ConfigError {
                    detail: format!(
                        "internal_api.token_audience ({:?}) must differ from \
                         token.audience: a shared audience lets any user access token minted \
                         by this service's key manager be replayed as an operator \
                         credential",
                        self.internal_api.token_audience
                    ),
                });
            }
            if let Some((name, _)) = self
                .oauth21
                .find_resource_by_uri(&self.internal_api.token_audience)
            {
                // Same replay defense as above, extended to every OAuth 2.1
                // resource audience minted by the shared key manager.
                return Err(Error::ConfigError {
                    detail: format!(
                        "oauth21.resources.{name}.uri must differ from \
                         internal_api.token_audience ({:?}): a shared audience lets an OAuth \
                         client access token be replayed as an operator credential",
                        self.internal_api.token_audience
                    ),
                });
            }
        }

        if self.internal_api.uses_mtls()
            && self.internal_api.mtls_subject_header().trim().is_empty()
        {
            return Err(Error::ConfigError {
                detail: "internal_api.mtls.subject_header must be non-empty while the mtls \
                         mechanism is enabled"
                    .to_string(),
            });
        }

        if self.internal_api.max_auth_failures == 0 {
            return Err(Error::ConfigError {
                detail: "internal_api.max_auth_failures must be non-zero".to_string(),
            });
        }

        Ok(())
    }
}

/// Default request-body ceiling shared by native and embedded hosts: 2 MiB.
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Canonicalise a `[server] base_path` value from its deserialized form:
///
/// - `None` stays `None`.
/// - `Some("")` and `Some("/")` become `None` — both spell "no mount
///   prefix", and keeping them as `Some` would force every consumer
///   (strip middleware, embedded hosts) to re-derive that fact.
/// - A single trailing `/` is trimmed (`Some("/prod/")` → `Some("/prod")`),
///   because the strip layer matches at a segment boundary and a trailing
///   slash would otherwise make `"/prod/health"` fail to match its own
///   prefix.
///
/// A value without a leading `/` is returned unchanged: normalisation never
/// invents path structure the operator did not write; resolution rejects it
/// instead, naming the field.
fn normalise_base_path(base_path: Option<String>) -> Option<String> {
    let base_path = base_path?;
    // Trim exactly one trailing slash, then fold any resulting root/empty
    // form back to unset (`"/"` → `None`, `"//"` → `None`) so the canonical
    // set is closed under the operation.
    let trimmed = match base_path.strip_suffix('/') {
        Some(head) => head.to_string(),
        None => base_path,
    };
    if trimmed.is_empty() || trimmed == "/" {
        None
    } else {
        Some(trimmed)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RawServerConfig {
    pub host: String,
    pub port: u16,
    pub issuer: String,
    pub role: String,
    pub request_timeout: String,
    /// Maximum request body accepted by every host before buffering.
    pub max_request_body_bytes: usize,
    pub base_path: Option<String>,
    /// CIDR blocks of reverse proxies whose `X-Forwarded-For` may be trusted.
    pub trusted_proxies: Vec<String>,
    /// How many proxy hops to strip when resolving the client address.
    pub trusted_proxy_hops: usize,
}

impl Default for RawServerConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 0,
            issuer: String::new(),
            role: String::new(),
            request_timeout: String::new(),
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            base_path: None,
            trusted_proxies: Vec::new(),
            trusted_proxy_hops: DEFAULT_TRUSTED_PROXY_HOPS,
        }
    }
}

/// Default for `server.trusted_proxy_hops`: one reverse proxy in front.
pub const DEFAULT_TRUSTED_PROXY_HOPS: usize = 1;
/// Upper bound on `server.trusted_proxy_hops`.
pub const MAX_TRUSTED_PROXY_HOPS: usize = 16;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub issuer: HttpsUrl,
    pub role: ServerRole,
    pub request_timeout: std::time::Duration,
    /// Maximum request body accepted by every host before buffering.
    pub max_request_body_bytes: usize,
    /// Path prefix (e.g. `"/prod"`) stripped from incoming request paths
    /// before routing. Canonical by construction: resolution folds `""`/`"/"`
    /// into `None`, trims one trailing `/`, and rejects a value with no
    /// leading `/` — the strip middleware never re-derives these cases on the
    /// per-request path.
    pub base_path: Option<String>,
    /// CIDR blocks of reverse proxies whose forwarded-address headers may be
    /// trusted; parsed at load so the middleware never re-parses per request.
    pub trusted_proxies: Vec<IpNet>,
    /// How many proxy hops to strip when resolving the client address.
    /// Narrowed at load to `1..=MAX_TRUSTED_PROXY_HOPS`.
    pub trusted_proxy_hops: usize,
}

impl ServerConfig {
    fn resolve(raw: RawServerConfig) -> Result<Self, Error> {
        Ok(Self {
            host: raw.host,
            port: raw.port,
            issuer: HttpsUrl::parse_field("server.issuer", raw.issuer)?,
            // Fail-closed default: a config that never names a role serves
            // only the exchange plane; the admin plane is an explicit act.
            role: if raw.role.is_empty() {
                ServerRole::Exchange
            } else {
                ServerRole::parse_field("server.role", raw.role)?
            },
            request_timeout: parse_duration_field("server.request_timeout", &raw.request_timeout)?,
            max_request_body_bytes: raw.max_request_body_bytes,
            base_path: {
                let base_path = normalise_base_path(raw.base_path);
                if let Some(base_path) = &base_path {
                    let is_canonical = base_path.len() > 1
                        && base_path.starts_with('/')
                        && !base_path.ends_with('/');
                    if !is_canonical {
                        return Err(Error::ConfigError {
                            detail: format!(
                                "server.base_path {base_path:?} must start with '/' and carry \
                                 at least one non-slash character (\"\" and \"/\" mean unset, a \
                                 trailing \"/\" is trimmed at load)"
                            ),
                        });
                    }
                }
                base_path
            },
            trusted_proxies: raw
                .trusted_proxies
                .iter()
                .map(|cidr| {
                    cidr.parse::<IpNet>().map_err(|_| Error::ConfigError {
                        detail: format!("server.trusted_proxies entry {cidr:?} must be a CIDR"),
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
            trusted_proxy_hops: {
                if !(1..=MAX_TRUSTED_PROXY_HOPS).contains(&raw.trusted_proxy_hops) {
                    return Err(Error::ConfigError {
                        detail: format!(
                            "server.trusted_proxy_hops must be between 1 and {MAX_TRUSTED_PROXY_HOPS}"
                        ),
                    });
                }
                raw.trusted_proxy_hops
            },
        })
    }
}

/// `[session]`: settings for how sessions are described.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawSessionConfig {
    pub location: RawSessionLocationConfig,
}

/// `[session.location]`: operator-named request headers that carry a session's
/// location and client address. Every field is off by default.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawSessionLocationConfig {
    pub city_header: String,
    pub region_header: String,
    pub country_header: String,
    pub ip_header: String,
    /// Honour the named headers from any peer, not just `server.trusted_proxies`.
    /// States a deployment fact the service cannot verify: the origin is
    /// unreachable except through the proxy that sets these headers.
    pub trust_headers_from_any_peer: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SessionConfig {
    pub location: SessionLocationConfig,
}

impl SessionConfig {
    fn resolve(raw: RawSessionConfig) -> Result<Self, Error> {
        Ok(Self {
            location: SessionLocationConfig::resolve(raw.location)?,
        })
    }
}

/// Resolved `[session.location]`. Header names are validated and lowercased at
/// load; `None` means that field is disabled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionLocationConfig {
    pub city_header: Option<String>,
    pub region_header: Option<String>,
    pub country_header: Option<String>,
    pub ip_header: Option<String>,
    pub trust_headers_from_any_peer: bool,
}

impl SessionLocationConfig {
    /// Whether any header is named, i.e. whether the middleware has anything
    /// to read.
    pub fn is_enabled(&self) -> bool {
        self.city_header.is_some()
            || self.region_header.is_some()
            || self.country_header.is_some()
            || self.ip_header.is_some()
    }

    fn resolve(raw: RawSessionLocationConfig) -> Result<Self, Error> {
        fn header(field: &str, value: String) -> Result<Option<String>, Error> {
            if value.is_empty() {
                return Ok(None);
            }
            // RFC 9110 token characters.
            let is_token = value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
            if !is_token {
                return Err(Error::ConfigError {
                    detail: format!(
                        "session.location.{field} {value:?} is not a valid HTTP header name"
                    ),
                });
            }
            Ok(Some(value.to_ascii_lowercase()))
        }

        let resolved = Self {
            city_header: header("city_header", raw.city_header)?,
            region_header: header("region_header", raw.region_header)?,
            country_header: header("country_header", raw.country_header)?,
            ip_header: header("ip_header", raw.ip_header)?,
            trust_headers_from_any_peer: raw.trust_headers_from_any_peer,
        };

        let named: Vec<&String> = [
            &resolved.city_header,
            &resolved.region_header,
            &resolved.country_header,
            &resolved.ip_header,
        ]
        .into_iter()
        .flatten()
        .collect();
        for (i, name) in named.iter().enumerate() {
            if named[..i].contains(name) {
                return Err(Error::ConfigError {
                    detail: format!(
                        "session.location header {name:?} is named more than once; \
                         header names must be distinct"
                    ),
                });
            }
        }
        if resolved.trust_headers_from_any_peer && !resolved.is_enabled() {
            return Err(Error::ConfigError {
                detail: "session.location.trust_headers_from_any_peer = true requires at least \
                         one session.location header to be named"
                    .to_string(),
            });
        }
        Ok(resolved)
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawRegistrationConfig {
    pub mode: String,
    pub domain_allowlist: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct RegistrationConfig {
    pub mode: RegistrationMode,
    pub domain_allowlist: Option<Vec<AsciiDomainPattern>>,
}

impl RegistrationConfig {
    fn resolve(raw: RawRegistrationConfig) -> Result<Self, Error> {
        Ok(Self {
            mode: RegistrationMode::parse_field("registration.mode", raw.mode)?,
            domain_allowlist: raw
                .domain_allowlist
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|entry| {
                            AsciiDomainPattern::parse_field("registration.domain_allowlist", entry)
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RawTokenConfig {
    pub access_token_ttl: String,
    pub refresh_token_ttl: String,
    pub audience: String,
    pub custom_claims: Option<HashMap<String, String>>,
    /// Whether each refresh-token redemption mints a replacement and retires
    /// the presented generation (the default), or restores reusable tokens for
    /// clients that cannot discard a rotated token. `false` disables both the
    /// replacement response and rotation itself; retirement records left over
    /// from a rotation-enabled period are then refused as unknown.
    pub refresh_rotation: bool,
    /// Duration string: how long a replaced refresh token still works, counted
    /// from its own replacement and however often it is used. Narrowed at load:
    /// strictly positive and capped at [`MAX_REFRESH_ROTATION_GRACE_SECS`].
    pub refresh_rotation_grace: String,
    /// Duration string bounding how long a retired generation is remembered so
    /// its re-presentation raises a reuse alarm; per record it is additionally
    /// capped at the family's own `expires_at`. Narrowed at load: strictly
    /// positive.
    pub refresh_reuse_retention: String,
}

impl Default for RawTokenConfig {
    fn default() -> Self {
        Self {
            access_token_ttl: String::new(),
            refresh_token_ttl: String::new(),
            audience: String::new(),
            custom_claims: None,
            refresh_rotation: true,
            refresh_rotation_grace: DEFAULT_REFRESH_ROTATION_GRACE.to_string(),
            refresh_reuse_retention: DEFAULT_REFRESH_REUSE_RETENTION.to_string(),
        }
    }
}

/// Upper bound, in seconds, on `[token] refresh_rotation_grace`. The grace
/// window is a deliberate weakening — inside it a superseded generation may
/// still rotate — so an unbounded window is indistinguishable from no
/// rotation. See `06-configuration.md` → `[token]`.
pub const MAX_REFRESH_ROTATION_GRACE_SECS: u64 = 60;

/// Default for `[token] refresh_rotation_grace`: covers a retried HTTP round
/// trip and little else. Named rather than a bare literal so the value backing
/// resolution, `RawTokenConfig::default`, and the docs stay in lockstep. See
/// `06-configuration.md` → Defaults summary.
pub const DEFAULT_REFRESH_ROTATION_GRACE: &str = "10s";

/// Default for `[token] refresh_reuse_retention`: long enough to cover an
/// attacker racing the legitimate holder for the current credential, short
/// enough that continuously-refreshing families do not accumulate thousands of
/// retirement records. See `06-configuration.md` → Defaults summary.
pub const DEFAULT_REFRESH_REUSE_RETENTION: &str = "24h";

#[derive(Debug, Clone)]
pub struct TokenConfig {
    pub access_token_ttl: std::time::Duration,
    pub refresh_token_ttl: std::time::Duration,
    pub audience: NonEmptyString,
    pub custom_claims: Option<HashMap<String, String>>,
    /// Whether refresh-token redemption rotates the presented generation.
    pub refresh_rotation: bool,
    /// How long a replaced refresh token still works, counted from its own
    /// replacement and however often it is used. Strictly positive, at most
    /// [`MAX_REFRESH_ROTATION_GRACE_SECS`].
    pub refresh_rotation_grace: std::time::Duration,
    /// How long a retired generation is remembered so its re-presentation
    /// raises a reuse alarm. Strictly positive.
    pub refresh_reuse_retention: std::time::Duration,
}

impl TokenConfig {
    /// The reuse-retention window in seconds. The session adapters compute
    /// every retirement record's deadline from this. Mirrors
    /// [`SessionRepositoryConfig::cleanup_interval_secs`].
    pub fn refresh_reuse_retention_secs(&self) -> u64 {
        self.refresh_reuse_retention.as_secs()
    }
}

impl TokenConfig {
    fn resolve(raw: RawTokenConfig) -> Result<Self, Error> {
        Ok(Self {
            access_token_ttl: parse_duration_field(
                "token.access_token_ttl",
                &raw.access_token_ttl,
            )?,
            refresh_token_ttl: parse_duration_field(
                "token.refresh_token_ttl",
                &raw.refresh_token_ttl,
            )?,
            audience: NonEmptyString::parse_field("token.audience", raw.audience)?,
            custom_claims: raw.custom_claims,
            refresh_rotation: raw.refresh_rotation,
            refresh_rotation_grace: parse_positive_duration_field_capped(
                "token.refresh_rotation_grace",
                &raw.refresh_rotation_grace,
                MAX_REFRESH_ROTATION_GRACE_SECS,
            )?,
            refresh_reuse_retention: parse_positive_duration_field(
                "token.refresh_reuse_retention",
                &raw.refresh_reuse_retention,
            )?,
        })
    }
}

/// Default for `[oauth21] tx_ttl`: lifetime of a `PendingUpstream` /
/// `AwaitingConsent` transaction and `Max-Age` of the consent cookie.
pub const DEFAULT_OAUTH21_TX_TTL: &str = "10m";
/// Upper bound, in seconds, on `[oauth21] tx_ttl` (1h).
pub const MAX_OAUTH21_TX_TTL_SECS: u64 = 60 * 60;
/// Default for `[oauth21] auth_code_ttl`: redemption lifetime of an issued
/// authorization code.
pub const DEFAULT_OAUTH21_AUTH_CODE_TTL: &str = "60s";
/// Upper bound, in seconds, on `[oauth21] auth_code_ttl` (10m).
pub const MAX_OAUTH21_AUTH_CODE_TTL_SECS: u64 = 10 * 60;
/// Default for `[oauth21] consent_cookie_name`.
pub const DEFAULT_OAUTH21_CONSENT_COOKIE_NAME: &str = "oidc_exchange_oauth_tx";
/// Longest accepted `[oauth21] consent_cookie_name`, in bytes.
pub const MAX_COOKIE_NAME_LEN: usize = 64;
/// Longest accepted `[oauth21] consent_cookie_path`, in bytes.
pub const MAX_COOKIE_PATH_LEN: usize = 256;
/// Longest accepted OAuth 2.1 `client_id` / `redirect_uri`, in bytes — the
/// same bound `GET /authorize` applies to the presented values.
pub const MAX_OAUTH21_CLIENT_PARAM_LEN: usize = 2048;

/// Serde mirror of `[oauth21]`, resolved into [`OAuth21Config`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RawOAuth21Config {
    /// Opt-in switch for the OAuth 2.1 Authorization Server. Off by default.
    pub enabled: bool,
    /// Public OAuth 2.1 issuer; falls back to `server.issuer`.
    pub issuer: Option<String>,
    /// Name of the `[providers.<name>]` block (adapter `oidc`) end-user login
    /// is federated to. Required when `enabled`.
    pub upstream_provider: Option<String>,
    /// Static callback URL registered with the upstream provider; must route
    /// to `GET /callback`. Required when `enabled`.
    pub upstream_redirect_uri: Option<String>,
    /// Host application consent page. Required when `enabled`.
    pub consent_url: Option<String>,
    pub tx_ttl: String,
    pub auth_code_ttl: String,
    pub consent_cookie_name: String,
    /// Explicit consent-cookie `Path`; defaults to `consent_url`'s URL path.
    pub consent_cookie_path: Option<String>,
    /// Named resource/audience profiles, `[oauth21.resources.<name>]`.
    pub resources: HashMap<String, RawResourceProfileConfig>,
    /// Static pre-registered public PKCE clients, `[oauth21.clients.<name>]`.
    pub clients: HashMap<String, RawOAuth21ClientConfig>,
    /// Opt-in Client ID Metadata Documents resolution, `[oauth21.cimd]`.
    pub cimd: RawCimdConfig,
}

impl Default for RawOAuth21Config {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: None,
            upstream_provider: None,
            upstream_redirect_uri: None,
            consent_url: None,
            tx_ttl: DEFAULT_OAUTH21_TX_TTL.to_string(),
            auth_code_ttl: DEFAULT_OAUTH21_AUTH_CODE_TTL.to_string(),
            consent_cookie_name: DEFAULT_OAUTH21_CONSENT_COOKIE_NAME.to_string(),
            consent_cookie_path: None,
            resources: HashMap::new(),
            clients: HashMap::new(),
            cimd: RawCimdConfig::default(),
        }
    }
}

/// Serde mirror of one `[oauth21.resources.<name>]` profile.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawResourceProfileConfig {
    pub uri: String,
    pub access_token_ttl: Option<String>,
    pub refresh_token_ttl: Option<String>,
    pub scopes: Vec<String>,
}

/// Serde mirror of one `[oauth21.clients.<name>]` static client.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawOAuth21ClientConfig {
    pub client_id: String,
    pub client_name: String,
    pub client_uri: Option<String>,
    pub logo_uri: Option<String>,
    pub redirect_uris: Vec<String>,
    /// Defaults to `"none"`, the only accepted value.
    pub token_endpoint_auth_method: Option<String>,
}

/// Resolved `[oauth21]`: the opt-in OAuth 2.1 Authorization Server settings,
/// its named resource/audience profiles (which live alongside the `[token]`
/// first-party profile; an `oauth_client` family refreshes against them only
/// while the server is enabled), and its static clients.
///
/// Every field is validated against its closed domain at load whether or not
/// `enabled` is set; the cross-field completeness rules (required fields,
/// upstream provider adapter, at least one resource, distinct client ids,
/// the derived consent-cookie path) run only when `enabled = true`, so the
/// three `Option` fields below are guaranteed `Some` whenever `enabled`.
#[derive(Debug, Clone)]
pub struct OAuth21Config {
    pub enabled: bool,
    /// The configured `oauth21.issuer`, if any (https, no query/fragment).
    pub issuer: Option<HttpsUrl>,
    /// `oauth21.issuer` when configured, else `server.issuer`, with trailing
    /// `/` characters removed. Computed once at resolve and used
    /// byte-identically as the RFC 8414 `issuer`, the endpoint prefix in the
    /// metadata document, the RFC 9207 `iss` redirect parameter, and the
    /// `iss` claim of `oauth_client` access JWTs.
    pub effective_issuer: String,
    /// `Some` whenever `enabled`.
    pub upstream_provider: Option<String>,
    /// `Some` whenever `enabled` (https, no fragment).
    pub upstream_redirect_uri: Option<HttpsUrl>,
    /// `Some` whenever `enabled` (https, no query or fragment).
    pub consent_url: Option<HttpsUrl>,
    /// Strictly positive, at most [`MAX_OAUTH21_TX_TTL_SECS`].
    pub tx_ttl: std::time::Duration,
    /// Strictly positive, at most [`MAX_OAUTH21_AUTH_CODE_TTL_SECS`].
    pub auth_code_ttl: std::time::Duration,
    pub consent_cookie_name: CookieName,
    /// The explicitly configured cookie `Path`; see
    /// [`Self::effective_consent_cookie_path`] for the value to emit.
    pub consent_cookie_path: Option<CookiePath>,
    /// Profiles keyed by their validated [`ResourceName`]; ordered so
    /// iteration (and the offender a validation error names) is
    /// deterministic.
    pub resources: std::collections::BTreeMap<String, ResourceProfileConfig>,
    /// Static clients keyed by their `[oauth21.clients.<name>]` key.
    pub clients: std::collections::BTreeMap<String, OAuth21ClientConfig>,
    /// Opt-in CIMD resolution, `[oauth21.cimd]`. Field domains are always
    /// validated; the cross-field checks run in `Config::validate`.
    pub cimd: CimdConfig,
    /// The resolved cookie path: the explicit `consent_cookie_path`, else the
    /// URL path component of `consent_url` (validated as a [`CookiePath`]
    /// when `enabled`), else `"/"`.
    resolved_consent_cookie_path: String,
}

impl Default for OAuth21Config {
    /// The disabled, empty configuration (`server.issuer` unknown, so the
    /// effective issuer is empty). Real configurations come from
    /// [`Config::resolve`].
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: None,
            effective_issuer: String::new(),
            upstream_provider: None,
            upstream_redirect_uri: None,
            consent_url: None,
            tx_ttl: std::time::Duration::from_secs(600),
            auth_code_ttl: std::time::Duration::from_secs(60),
            consent_cookie_name: CookieName(DEFAULT_OAUTH21_CONSENT_COOKIE_NAME.to_string()),
            consent_cookie_path: None,
            resources: std::collections::BTreeMap::new(),
            clients: std::collections::BTreeMap::new(),
            cimd: CimdConfig::default(),
            resolved_consent_cookie_path: "/".to_string(),
        }
    }
}

impl OAuth21Config {
    fn resolve(raw: RawOAuth21Config, server_issuer: &HttpsUrl) -> Result<Self, Error> {
        let mut resources = std::collections::BTreeMap::new();
        for (name, raw_resource) in raw.resources {
            let name = ResourceName::parse(&name)?;
            let resource = ResourceProfileConfig::resolve(name.as_str(), raw_resource)?;
            resources.insert(name.into_inner(), resource);
        }

        let mut clients = std::collections::BTreeMap::new();
        for (name, raw_client) in raw.clients {
            let client = OAuth21ClientConfig::resolve(&name, raw_client)?;
            clients.insert(name, client);
        }
        let cimd = CimdConfig::resolve(raw.cimd)?;

        let issuer = raw
            .issuer
            .map(|value| parse_oauth21_https_url("oauth21.issuer", value, false))
            .transpose()?;
        let effective_issuer = issuer
            .as_ref()
            .unwrap_or(server_issuer)
            .as_str()
            .trim_end_matches('/')
            .to_string();
        let upstream_provider = raw
            .upstream_provider
            .map(|value| NonEmptyString::parse_field("oauth21.upstream_provider", value))
            .transpose()?
            .map(NonEmptyString::into_inner);
        let upstream_redirect_uri = raw
            .upstream_redirect_uri
            .map(|value| parse_oauth21_https_url("oauth21.upstream_redirect_uri", value, true))
            .transpose()?;
        let consent_url = raw
            .consent_url
            .map(|value| parse_oauth21_https_url("oauth21.consent_url", value, false))
            .transpose()?;
        let tx_ttl = parse_positive_duration_field_capped(
            "oauth21.tx_ttl",
            &raw.tx_ttl,
            MAX_OAUTH21_TX_TTL_SECS,
        )?;
        let auth_code_ttl = parse_positive_duration_field_capped(
            "oauth21.auth_code_ttl",
            &raw.auth_code_ttl,
            MAX_OAUTH21_AUTH_CODE_TTL_SECS,
        )?;
        let consent_cookie_name =
            CookieName::parse_field("oauth21.consent_cookie_name", &raw.consent_cookie_name)?;
        let consent_cookie_path = raw
            .consent_cookie_path
            .map(|value| CookiePath::parse_field("oauth21.consent_cookie_path", &value))
            .transpose()?;

        // The fallback path is validated (and a violation rejected) only when
        // the server is enabled; a disabled configuration never emits the
        // cookie, so an unusable derived path degrades to "/" there.
        let resolved_consent_cookie_path = match (&consent_cookie_path, &consent_url) {
            (Some(path), _) => path.as_str().to_string(),
            (None, Some(url)) => {
                let derived = url_path_component(url.as_str());
                match CookiePath::parse_field("oauth21.consent_url (URL path component)", derived) {
                    Ok(path) => path.into_inner(),
                    Err(err) if raw.enabled => {
                        return Err(Error::ConfigError {
                            detail: format!(
                                "{} — set oauth21.consent_cookie_path explicitly or fix \
                                 oauth21.consent_url",
                                match err {
                                    Error::ConfigError { detail } => detail,
                                    other => other.to_string(),
                                }
                            ),
                        })
                    }
                    Err(_) => "/".to_string(),
                }
            }
            (None, None) => "/".to_string(),
        };

        Ok(Self {
            enabled: raw.enabled,
            issuer,
            effective_issuer,
            upstream_provider,
            upstream_redirect_uri,
            consent_url,
            tx_ttl,
            auth_code_ttl,
            consent_cookie_name,
            consent_cookie_path,
            resources,
            clients,
            cimd,
            resolved_consent_cookie_path,
        })
    }

    /// The `Path` attribute for the browser-binding consent cookie set by
    /// `GET /callback`: the configured `consent_cookie_path`, or (when
    /// omitted) the URL path component of `consent_url`, validated as a
    /// [`CookiePath`] at load whenever `enabled`. Emitted verbatim.
    pub fn effective_consent_cookie_path(&self) -> &str {
        &self.resolved_consent_cookie_path
    }

    /// The configured profile whose `uri` equals `uri` byte-for-byte, with its
    /// name. No normalization: the canonical spelling is enforced at load.
    pub fn find_resource_by_uri(&self, uri: &str) -> Option<(&str, &ResourceProfileConfig)> {
        self.resources
            .iter()
            .find(|(_, resource)| resource.uri.as_str() == uri)
            .map(|(name, resource)| (name.as_str(), resource))
    }

    /// The static client whose `client_id` equals `client_id` byte-for-byte.
    pub fn find_client_by_id(&self, client_id: &str) -> Option<&OAuth21ClientConfig> {
        self.clients
            .values()
            .find(|client| client.client_id == client_id)
    }

    /// The sorted, deduplicated union of every configured resource's
    /// `scopes` — RFC 8414 `scopes_supported`.
    pub fn scopes_supported(&self) -> Vec<String> {
        let set: std::collections::BTreeSet<&String> = self
            .resources
            .values()
            .flat_map(|resource| resource.scopes.iter())
            .collect();
        set.into_iter().cloned().collect()
    }
}

// ---------------------------------------------------------------------------
// [oauth21.cimd]
// ---------------------------------------------------------------------------

/// Default `[oauth21.cimd] max_body_bytes` (16 KiB).
pub const DEFAULT_CIMD_MAX_BODY_BYTES: usize = 16_384;
/// Inclusive bounds on `[oauth21.cimd] max_body_bytes` (1 KiB to 64 KiB).
pub const CIMD_MAX_BODY_BYTES_RANGE: std::ops::RangeInclusive<usize> = 1024..=65_536;
/// Default `[oauth21.cimd] timeout_ms`.
pub const DEFAULT_CIMD_TIMEOUT_MS: u64 = 5000;
/// Inclusive bounds on `[oauth21.cimd] timeout_ms`.
pub const CIMD_TIMEOUT_MS_RANGE: std::ops::RangeInclusive<u64> = 500..=30_000;
/// Default `[oauth21.cimd] cache_ttl`.
pub const DEFAULT_CIMD_CACHE_TTL: &str = "5m";
/// Upper bound, in seconds, on `[oauth21.cimd] cache_ttl` (24h).
pub const MAX_CIMD_CACHE_TTL_SECS: u64 = 86_400;
/// Default `[oauth21.cimd] max_cache_entries`.
pub const DEFAULT_CIMD_MAX_CACHE_ENTRIES: usize = 256;
/// Inclusive bounds on `[oauth21.cimd] max_cache_entries`.
pub const CIMD_MAX_CACHE_ENTRIES_RANGE: std::ops::RangeInclusive<usize> = 1..=4096;
/// Most entries in each of `allowed_hosts` / `blocked_hosts`.
pub const MAX_CIMD_HOST_LIST_LEN: usize = 256;
/// Longest accepted [`CimdHostPattern`], in bytes.
pub const MAX_CIMD_HOST_PATTERN_LEN: usize = 256;

/// Serde mirror of `[oauth21.cimd]`, resolved into [`CimdConfig`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawCimdConfig {
    pub enabled: bool,
    pub max_body_bytes: usize,
    pub timeout_ms: u64,
    pub cache_ttl: String,
    pub max_cache_entries: usize,
    pub allowed_hosts: Vec<String>,
    pub blocked_hosts: Vec<String>,
}

impl Default for RawCimdConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_body_bytes: DEFAULT_CIMD_MAX_BODY_BYTES,
            timeout_ms: DEFAULT_CIMD_TIMEOUT_MS,
            cache_ttl: DEFAULT_CIMD_CACHE_TTL.to_string(),
            max_cache_entries: DEFAULT_CIMD_MAX_CACHE_ENTRIES,
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
        }
    }
}

/// Resolved `[oauth21.cimd]`: opt-in Client ID Metadata Documents
/// resolution. Every field is within its closed domain; the cross-field
/// checks (`oauth21.enabled`, `timeout <= server.request_timeout`) run in
/// `Config::validate` only when `enabled`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CimdConfig {
    pub enabled: bool,
    /// Streaming body ceiling, within [`CIMD_MAX_BODY_BYTES_RANGE`].
    pub max_body_bytes: usize,
    /// `timeout_ms`: the one budget covering a whole cold resolution, within
    /// [`CIMD_TIMEOUT_MS_RANGE`] milliseconds.
    pub timeout: std::time::Duration,
    /// Default and maximum cache TTL, `1s..=24h`.
    pub cache_ttl: std::time::Duration,
    /// Cache bound, within [`CIMD_MAX_CACHE_ENTRIES_RANGE`].
    pub max_cache_entries: usize,
    /// When non-empty, only matching hosts are fetched (portless entries on
    /// port 443 only).
    pub allowed_hosts: Vec<CimdHostPattern>,
    /// Always wins over `allowed_hosts` (portless entries on every port).
    pub blocked_hosts: Vec<CimdHostPattern>,
}

impl Default for CimdConfig {
    /// The committed defaults, disabled.
    fn default() -> Self {
        Self {
            enabled: false,
            max_body_bytes: DEFAULT_CIMD_MAX_BODY_BYTES,
            timeout: std::time::Duration::from_millis(DEFAULT_CIMD_TIMEOUT_MS),
            cache_ttl: std::time::Duration::from_secs(300),
            max_cache_entries: DEFAULT_CIMD_MAX_CACHE_ENTRIES,
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
        }
    }
}

/// Why [`CimdConfig::check_host`] refused a `(host, port)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CimdHostPolicyViolation {
    /// Matched an `oauth21.cimd.blocked_hosts` entry.
    Blocked,
    /// `oauth21.cimd.allowed_hosts` is non-empty and nothing matched.
    NotAllowed,
}

impl CimdConfig {
    fn resolve(raw: RawCimdConfig) -> Result<Self, Error> {
        if !CIMD_MAX_BODY_BYTES_RANGE.contains(&raw.max_body_bytes) {
            return Err(Error::ConfigError {
                detail: format!(
                    "oauth21.cimd.max_body_bytes: {} is outside {}..={}",
                    raw.max_body_bytes,
                    CIMD_MAX_BODY_BYTES_RANGE.start(),
                    CIMD_MAX_BODY_BYTES_RANGE.end()
                ),
            });
        }
        if !CIMD_TIMEOUT_MS_RANGE.contains(&raw.timeout_ms) {
            return Err(Error::ConfigError {
                detail: format!(
                    "oauth21.cimd.timeout_ms: {} is outside {}..={}",
                    raw.timeout_ms,
                    CIMD_TIMEOUT_MS_RANGE.start(),
                    CIMD_TIMEOUT_MS_RANGE.end()
                ),
            });
        }
        let cache_ttl = parse_positive_duration_field_capped(
            "oauth21.cimd.cache_ttl",
            &raw.cache_ttl,
            MAX_CIMD_CACHE_TTL_SECS,
        )?;
        if !CIMD_MAX_CACHE_ENTRIES_RANGE.contains(&raw.max_cache_entries) {
            return Err(Error::ConfigError {
                detail: format!(
                    "oauth21.cimd.max_cache_entries: {} is outside {}..={}",
                    raw.max_cache_entries,
                    CIMD_MAX_CACHE_ENTRIES_RANGE.start(),
                    CIMD_MAX_CACHE_ENTRIES_RANGE.end()
                ),
            });
        }
        let allowed_hosts = parse_cimd_host_list("oauth21.cimd.allowed_hosts", raw.allowed_hosts)?;
        let blocked_hosts = parse_cimd_host_list("oauth21.cimd.blocked_hosts", raw.blocked_hosts)?;
        Ok(Self {
            enabled: raw.enabled,
            max_body_bytes: raw.max_body_bytes,
            timeout: std::time::Duration::from_millis(raw.timeout_ms),
            cache_ttl,
            max_cache_entries: raw.max_cache_entries,
            allowed_hosts,
            blocked_hosts,
        })
    }

    /// `timeout` in milliseconds (the configured `timeout_ms`).
    pub fn timeout_ms(&self) -> u64 {
        u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX)
    }

    /// `cache_ttl` in whole seconds.
    pub fn cache_ttl_secs(&self) -> u64 {
        self.cache_ttl.as_secs()
    }

    /// The host policy (`03-service-flows.md` → CIMD client resolution,
    /// step 4) for an ASCII-lowercase `host` and effective `port`:
    /// `blocked_hosts` first (deny overrides; portless entries match every
    /// port), then — when `allowed_hosts` is non-empty — a required
    /// `allowed_hosts` match (portless entries match port 443 only). The
    /// closed IP blocklist is the adapter's and always runs before this.
    pub fn check_host(&self, host: &str, port: u16) -> Result<(), CimdHostPolicyViolation> {
        if self
            .blocked_hosts
            .iter()
            .any(|pattern| pattern.matches_blocked(host, port))
        {
            return Err(CimdHostPolicyViolation::Blocked);
        }
        if !self.allowed_hosts.is_empty()
            && !self
                .allowed_hosts
                .iter()
                .any(|pattern| pattern.matches_allowed(host, port))
        {
            return Err(CimdHostPolicyViolation::NotAllowed);
        }
        Ok(())
    }
}

fn parse_cimd_host_list(field: &str, raw: Vec<String>) -> Result<Vec<CimdHostPattern>, Error> {
    if raw.len() > MAX_CIMD_HOST_LIST_LEN {
        return Err(Error::ConfigError {
            detail: format!(
                "{field}: {} entries exceeds the maximum of {MAX_CIMD_HOST_LIST_LEN}",
                raw.len()
            ),
        });
    }
    raw.iter()
        .enumerate()
        .map(|(index, entry)| CimdHostPattern::parse_field(&format!("{field}[{index}]"), entry))
        .collect()
}

/// The host part of a [`CimdHostPattern`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum CimdHostMatch {
    /// An exact hostname.
    Exact(String),
    /// `*.<suffix>`: one or more labels followed by `.<suffix>`; never the
    /// bare apex.
    Subdomains(String),
}

/// One validated `oauth21.cimd.allowed_hosts` / `blocked_hosts` entry: an
/// exact ASCII DNS hostname (`claude.ai`), a single-leading-wildcard domain
/// with at least two labels after `*.` and no port (`*.example.com`), or an
/// exact `hostname:port` (`staging.example.com:8443`). Normalised to ASCII
/// lowercase with any trailing `.` stripped. No scheme, path, query,
/// fragment, userinfo, IP literal, or whitespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CimdHostPattern {
    host: CimdHostMatch,
    port: Option<u16>,
}

impl CimdHostPattern {
    /// Construct a validated pattern outside config deserialization.
    pub fn parse(value: &str) -> Result<Self, Error> {
        Self::parse_field("CIMD host pattern", value)
    }

    /// The explicit port, if the entry carried one.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    fn parse_field(field: &str, value: &str) -> Result<Self, Error> {
        let reject = |why: &str| Error::ConfigError {
            detail: format!("{field}: {value:?} is not a valid CIMD host pattern ({why})"),
        };
        if value.is_empty() {
            return Err(reject("empty"));
        }
        if value.len() > MAX_CIMD_HOST_PATTERN_LEN {
            return Err(reject("longer than 256 bytes"));
        }
        if !value.is_ascii() {
            return Err(reject("not ASCII"));
        }
        if value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(reject("contains whitespace or control characters"));
        }
        if value.contains("://") {
            return Err(reject("a scheme is not allowed"));
        }
        if value.contains(['/', '?', '#', '@', '[', ']', '\\', '%']) {
            return Err(reject(
                "path, query, fragment, userinfo, and IP literals are not allowed",
            ));
        }
        let lowered = value.to_ascii_lowercase();
        let (host_part, port) = match lowered.split_once(':') {
            None => (lowered.as_str(), None),
            Some((host, port)) => {
                if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(reject("port must be 1..=65535"));
                }
                match port.parse::<u16>() {
                    Ok(port @ 1..=u16::MAX) => (host, Some(port)),
                    _ => return Err(reject("port must be 1..=65535")),
                }
            }
        };
        let (wildcard, name) = match host_part.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, host_part),
        };
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.is_empty() {
            return Err(reject("empty host"));
        }
        if name.contains('*') {
            return Err(reject("only a single leading '*.' wildcard is allowed"));
        }
        let labels: Vec<&str> = name.split('.').collect();
        let labels_ok = labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !labels_ok {
            return Err(reject("not a DNS hostname"));
        }
        if matches!(
            url::Host::parse(name),
            Ok(url::Host::Ipv4(_) | url::Host::Ipv6(_))
        ) || name.parse::<std::net::IpAddr>().is_ok()
        {
            return Err(reject("IP literals are not allowed"));
        }
        if wildcard {
            if port.is_some() {
                return Err(reject("a wildcard entry cannot carry a port"));
            }
            if labels.len() < 2 {
                return Err(reject(
                    "a wildcard needs at least two domain labels after '*.'",
                ));
            }
            return Ok(Self {
                host: CimdHostMatch::Subdomains(name.to_string()),
                port: None,
            });
        }
        Ok(Self {
            host: CimdHostMatch::Exact(name.to_string()),
            port,
        })
    }

    fn host_matches(&self, host: &str) -> bool {
        match &self.host {
            CimdHostMatch::Exact(exact) => host == exact,
            CimdHostMatch::Subdomains(suffix) => host
                .strip_suffix(suffix.as_str())
                .and_then(|prefix| prefix.strip_suffix('.'))
                .is_some_and(|prefix| !prefix.is_empty()),
        }
    }

    /// `blocked_hosts` semantics: a portless entry matches every port.
    pub fn matches_blocked(&self, host: &str, port: u16) -> bool {
        self.host_matches(host) && self.port.is_none_or(|p| p == port)
    }

    /// `allowed_hosts` semantics: a portless entry matches port 443 only.
    pub fn matches_allowed(&self, host: &str, port: u16) -> bool {
        self.host_matches(host) && self.port.unwrap_or(443) == port
    }
}

impl std::fmt::Display for CimdHostPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.host {
            CimdHostMatch::Exact(host) => f.write_str(host)?,
            CimdHostMatch::Subdomains(suffix) => write!(f, "*.{suffix}")?,
        }
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

/// One resolved `[oauth21.clients.<name>]` static public PKCE client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuth21ClientConfig {
    /// Non-empty, at most [`MAX_OAUTH21_CLIENT_PARAM_LEN`] bytes; unique
    /// across all clients when `oauth21.enabled`.
    pub client_id: String,
    /// Non-empty display name.
    pub client_name: String,
    pub client_uri: Option<HttpsUrl>,
    pub logo_uri: Option<HttpsUrl>,
    /// Non-empty, duplicate-free, each admitted by [`validate_redirect_uri`];
    /// stored and compared verbatim.
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: crate::domain::TokenEndpointAuthMethod,
}

impl OAuth21ClientConfig {
    fn resolve(name: &str, raw: RawOAuth21ClientConfig) -> Result<Self, Error> {
        let field = |suffix: &str| format!("oauth21.clients.{name}.{suffix}");
        let client_id = NonEmptyString::parse_field(&field("client_id"), raw.client_id)?;
        if client_id.as_str().len() > MAX_OAUTH21_CLIENT_PARAM_LEN {
            return Err(Error::ConfigError {
                detail: format!(
                    "{}: longer than {MAX_OAUTH21_CLIENT_PARAM_LEN} bytes",
                    field("client_id")
                ),
            });
        }
        let client_name = NonEmptyString::parse_field(&field("client_name"), raw.client_name)?;
        let client_uri = raw
            .client_uri
            .map(|value| HttpsUrl::parse_field(&field("client_uri"), value))
            .transpose()?;
        let logo_uri = raw
            .logo_uri
            .map(|value| HttpsUrl::parse_field(&field("logo_uri"), value))
            .transpose()?;
        let token_endpoint_auth_method = match raw.token_endpoint_auth_method.as_deref() {
            None => crate::domain::TokenEndpointAuthMethod::None,
            Some(value) => {
                crate::domain::TokenEndpointAuthMethod::parse(value).ok_or_else(|| {
                    Error::ConfigError {
                        detail: format!(
                            "{}: {value:?} is not supported; every client is a public PKCE \
                             client (\"none\")",
                            field("token_endpoint_auth_method")
                        ),
                    }
                })?
            }
        };
        if raw.redirect_uris.is_empty() {
            return Err(Error::ConfigError {
                detail: format!("{}: must be non-empty", field("redirect_uris")),
            });
        }
        let mut redirect_uris: Vec<String> = Vec::with_capacity(raw.redirect_uris.len());
        for uri in raw.redirect_uris {
            validate_redirect_uri(&field("redirect_uris"), &uri)?;
            if redirect_uris.contains(&uri) {
                return Err(Error::ConfigError {
                    detail: format!("{}: duplicate entry {uri:?}", field("redirect_uris")),
                });
            }
            redirect_uris.push(uri);
        }
        Ok(Self {
            client_id: client_id.into_inner(),
            client_name: client_name.into_inner(),
            client_uri,
            logo_uri,
            redirect_uris,
            token_endpoint_auth_method,
        })
    }

    /// The normalized [`crate::domain::ResolvedClient`] a static
    /// `ClientResolver` returns for this entry.
    pub fn to_resolved_client(&self) -> crate::domain::ResolvedClient {
        crate::domain::ResolvedClient {
            client_id: self.client_id.clone(),
            client_name: self.client_name.clone(),
            client_uri: self.client_uri.as_ref().map(|u| u.as_str().to_string()),
            logo_uri: self.logo_uri.as_ref().map(|u| u.as_str().to_string()),
            redirect_uris: self.redirect_uris.clone(),
            token_endpoint_auth_method: self.token_endpoint_auth_method,
        }
    }
}

/// URI schemes never admitted as an OAuth 2.1 `redirect_uri`, compared ASCII
/// case-insensitively.
const DENIED_REDIRECT_URI_SCHEMES: &[&str] = &["javascript", "data", "vbscript", "blob", "file"];

/// Validate one OAuth 2.1 client `redirect_uri` against the admitted set
/// (shared by static `[oauth21.clients.*]` entries and, in change #83, CIMD
/// documents): a valid absolute URI of at most
/// [`MAX_OAUTH21_CLIENT_PARAM_LEN`] bytes with no fragment, no userinfo, and
/// no whitespace or control characters, in one of three forms —
///
/// - `https://` with a non-empty host;
/// - loopback `http://localhost`, `http://127.0.0.1`, or `http://[::1]` with
///   any port and path (RFC 8252 §7.3);
/// - a private-use URI scheme (RFC 8252 §7.1, e.g. `com.example.app:/cb`).
///
/// Non-loopback `http://` and the `javascript:`, `data:`, `vbscript:`,
/// `blob:`, and `file:` schemes are rejected (scheme compared ASCII
/// case-insensitively). No wildcard syntax exists; admitted values are
/// stored and compared verbatim.
pub fn validate_redirect_uri(field: &str, value: &str) -> Result<(), Error> {
    let reject = |why: &str| Error::ConfigError {
        detail: format!(
            "{field}: {} is not an admissible redirect URI ({why})",
            shown_url(value)
        ),
    };
    if value.is_empty() {
        return Err(reject("empty"));
    }
    if value.len() > MAX_OAUTH21_CLIENT_PARAM_LEN {
        return Err(reject("longer than 2048 bytes"));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(reject("contains whitespace or control characters"));
    }
    if value.contains('#') {
        return Err(reject("fragments are not allowed"));
    }
    let Some((scheme, rest)) = value.split_once(':') else {
        return Err(reject("not an absolute URI"));
    };
    let scheme_ok = scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !scheme_ok {
        return Err(reject("not an absolute URI"));
    }
    let scheme_lower = scheme.to_ascii_lowercase();
    if DENIED_REDIRECT_URI_SCHEMES.contains(&scheme_lower.as_str()) {
        return Err(reject("scheme is never admitted"));
    }
    let parsed = url::Url::parse(value).map_err(|_| reject("unparseable"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(reject("userinfo is not allowed"));
    }
    // The authority as written (`//authority` after the scheme), so the
    // host checks below see the operator's spelling rather than the
    // parser's normalization.
    let authority = rest.strip_prefix("//").map(|after| {
        let end = after.find(['/', '?']).unwrap_or(after.len());
        &after[..end]
    });
    if authority.is_some_and(|authority| authority.contains('@')) {
        return Err(reject("userinfo is not allowed"));
    }
    match scheme_lower.as_str() {
        "https" => {
            let host = authority.map(authority_host).unwrap_or("");
            if host.is_empty() {
                return Err(reject("https redirect URIs require a host"));
            }
        }
        "http" => {
            let host = authority.map(authority_host).unwrap_or("");
            let loopback =
                host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
            if !loopback {
                return Err(reject(
                    "http is admitted only for loopback hosts (localhost, 127.0.0.1, [::1])",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// The host part of a written URI authority: everything before an optional
/// `:port`, keeping a bracketed IPv6 literal (with its brackets) intact.
fn authority_host(authority: &str) -> &str {
    if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => &authority[..=end],
            None => authority,
        }
    } else {
        authority.split(':').next().unwrap_or("")
    }
}

/// The URL path component of an absolute `https` URL as written (no
/// normalization): everything from the first `/` after the authority up to
/// any `?` or `#`, or `"/"` when the URL has no path (an empty path is the
/// root, as for RFC 6265 §5.1.4's default-path).
fn url_path_component(url: &str) -> &str {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let without_suffix = after_scheme
        .find(['?', '#'])
        .map_or(after_scheme, |end| &after_scheme[..end]);
    without_suffix
        .find('/')
        .map_or("/", |start| &without_suffix[start..])
}

/// An [`HttpsUrl`] for an `[oauth21]` field: `https` only, parseable with a
/// non-empty host, no fragment, and (unless `allow_query`) no query.
fn parse_oauth21_https_url(
    field: &str,
    value: String,
    allow_query: bool,
) -> Result<HttpsUrl, Error> {
    let url = HttpsUrl::parse_field(field, value)?;
    let reject = |why: &str| Error::ConfigError {
        detail: format!("{field}: {} {why}", shown_url(url.as_str())),
    };
    if url.as_str().contains('#') {
        return Err(reject("must not carry a fragment"));
    }
    if !allow_query && url.as_str().contains('?') {
        return Err(reject("must not carry a query"));
    }
    let host_written = url
        .as_str()
        .strip_prefix("https://")
        .map(|rest| {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            authority_host(&rest[..end])
        })
        .unwrap_or("");
    if host_written.is_empty() || url::Url::parse(url.as_str()).is_err() {
        return Err(reject("is not a valid https URL with a host"));
    }
    Ok(url)
}

/// An RFC 6265 §4.1.1 cookie name: an RFC 7230 `token` of 1 to
/// [`MAX_COOKIE_NAME_LEN`] ASCII bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieName(String);

impl CookieName {
    /// Validate a cookie name outside config deserialization.
    pub fn parse(value: &str) -> Result<Self, Error> {
        Self::parse_field("cookie name", value)
    }

    fn parse_field(field: &str, value: &str) -> Result<Self, Error> {
        let is_token = !value.is_empty()
            && value.len() <= MAX_COOKIE_NAME_LEN
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if is_token {
            Ok(Self(value.to_string()))
        } else {
            Err(Error::ConfigError {
                detail: format!(
                    "{field}: {value:?} must be an RFC 6265 cookie-name token of \
                     1-{MAX_COOKIE_NAME_LEN} ASCII bytes"
                ),
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CookieName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// A cookie `Path` attribute value emitted verbatim (RFC 6265 §5.1.4): starts
/// with `/`, 1 to [`MAX_COOKIE_PATH_LEN`] printable ASCII bytes
/// (`0x21..=0x7E`) excluding `;`, `?`, `#`, and `\`, with no `.` or `..` path
/// segments (literal or percent-encoded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookiePath(String);

impl CookiePath {
    /// Validate a cookie path outside config deserialization.
    pub fn parse(value: &str) -> Result<Self, Error> {
        Self::parse_field("cookie path", value)
    }

    fn parse_field(field: &str, value: &str) -> Result<Self, Error> {
        let reject = |why: &str| Error::ConfigError {
            detail: format!("{field}: {value:?} is not a valid cookie path ({why})"),
        };
        if value.is_empty() {
            return Err(reject("empty"));
        }
        if !value.starts_with('/') {
            return Err(reject("must start with '/'"));
        }
        if value.len() > MAX_COOKIE_PATH_LEN {
            return Err(reject("longer than 256 bytes"));
        }
        if !value
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && !matches!(b, b';' | b'?' | b'#' | b'\\'))
        {
            return Err(reject(
                "only printable ASCII excluding ';', '?', '#', and '\\' is allowed",
            ));
        }
        for segment in value.split('/') {
            let lowered = segment.to_ascii_lowercase();
            if matches!(
                lowered.as_str(),
                "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
            ) {
                return Err(reject("dot segments are not allowed"));
            }
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for CookiePath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Longest accepted `[oauth21.resources.<name>]` key.
pub const MAX_RESOURCE_NAME_LEN: usize = 64;

/// Longest accepted canonical resource URI, in bytes.
pub const MAX_RESOURCE_URI_LEN: usize = 2048;

/// A validated `[oauth21.resources.<name>]` key: non-empty ASCII
/// `[A-Za-z0-9_-]`, at most [`MAX_RESOURCE_NAME_LEN`] characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResourceName(String);

impl ResourceName {
    pub fn parse(value: &str) -> Result<Self, Error> {
        let ok = !value.is_empty()
            && value.len() <= MAX_RESOURCE_NAME_LEN
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if ok {
            Ok(Self(value.to_string()))
        } else {
            Err(Error::ConfigError {
                detail: format!(
                    "oauth21.resources key {value:?} must be 1-{MAX_RESOURCE_NAME_LEN} \
                     characters of [A-Za-z0-9_-]"
                ),
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn into_inner(self) -> String {
        self.0
    }
}

/// A canonical RFC 8707 §2 resource URI: an absolute `https` URL with a host
/// and no userinfo, query, or fragment, in the single spelling this service
/// accepts — ASCII only, at most [`MAX_RESOURCE_URI_LEN`] bytes, lowercase
/// scheme and host, no explicit `:443`, and no `.`/`..` path segments. Stored
/// and compared verbatim (a trailing slash is significant); any other
/// spelling is refused rather than rewritten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalResourceUri(String);

impl CanonicalResourceUri {
    /// Validate `value` as a canonical resource URI, naming `field` in the
    /// error.
    pub fn parse_field(field: &str, value: &str) -> Result<Self, Error> {
        let reject = |why: &str| Error::ConfigError {
            detail: format!(
                "{field}: {} is not a canonical https resource URI ({why})",
                shown_url(value)
            ),
        };
        if value.is_empty() {
            return Err(reject("empty"));
        }
        if value.len() > MAX_RESOURCE_URI_LEN {
            return Err(reject("longer than 2048 bytes"));
        }
        if !value.is_ascii() {
            return Err(reject(
                "non-ASCII; use the xn-- form of an internationalized host",
            ));
        }
        if value
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
        {
            return Err(reject(
                "contains whitespace, control characters, or backslashes",
            ));
        }
        let Some(rest) = value.strip_prefix("https://") else {
            return Err(reject("scheme must be lowercase https"));
        };
        if value.contains('?') {
            return Err(reject("query components are not allowed"));
        }
        if value.contains('#') {
            return Err(reject("fragments are not allowed"));
        }
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err(reject("userinfo is not allowed"));
        }
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let Some(end) = bracketed.find(']') else {
                return Err(reject("unterminated IPv6 literal"));
            };
            let host = &authority[..end + 2];
            let after = &bracketed[end + 1..];
            let port = match after.strip_prefix(':') {
                Some(port) => Some(port),
                None if after.is_empty() => None,
                None => return Err(reject("unexpected characters after IPv6 literal")),
            };
            (host, port)
        } else {
            match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        if host.is_empty() {
            return Err(reject("missing host"));
        }
        if host.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(reject("host must be lowercase"));
        }
        if host.ends_with('.') {
            return Err(reject("host must not end with a dot"));
        }
        if let Some(port) = port {
            let canonical_digits = !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && !port.starts_with('0');
            if !canonical_digits || port.parse::<u16>().is_err() {
                return Err(reject("port must be a canonical decimal in 1-65535"));
            }
            if port == "443" {
                return Err(reject("the default port :443 must be omitted"));
            }
        }
        for segment in path.split('/') {
            let lowered = segment.to_ascii_lowercase();
            if matches!(
                lowered.as_str(),
                "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
            ) {
                return Err(reject("dot segments are not allowed"));
            }
        }
        // Secondary structural check by a full RFC 3986/WHATWG parser: what
        // the hand-rolled rules above accepted must parse to the same host
        // with no userinfo, query, or fragment.
        let parsed = url::Url::parse(value).map_err(|_| reject("unparseable"))?;
        let same_host = parsed
            .host_str()
            .is_some_and(|parsed_host| parsed_host == host);
        if parsed.scheme() != "https"
            || !same_host
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(reject("not in canonical form"));
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CanonicalResourceUri {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// One resolved `[oauth21.resources.<name>]` profile.
#[derive(Debug, Clone)]
pub struct ResourceProfileConfig {
    /// Canonical RFC 8707 resource URI; stamped verbatim as the JWT `aud`.
    pub uri: CanonicalResourceUri,
    /// Overrides `token.access_token_ttl` when set; strictly positive.
    pub access_token_ttl: Option<std::time::Duration>,
    /// Overrides `token.refresh_token_ttl` when set; strictly positive. Sets
    /// the absolute expiry of an `oauth_client` family at creation only.
    pub refresh_token_ttl: Option<std::time::Duration>,
    /// Allowed RFC 6749 §3.3 scope tokens: the live ceiling on what any
    /// family bound to this resource may be granted or minted. Unique; kept
    /// sorted.
    pub scopes: Vec<String>,
}

impl ResourceProfileConfig {
    fn resolve(name: &str, raw: RawResourceProfileConfig) -> Result<Self, Error> {
        let field = |suffix: &str| format!("oauth21.resources.{name}.{suffix}");
        let uri = CanonicalResourceUri::parse_field(&field("uri"), &raw.uri)?;
        let access_token_ttl = raw
            .access_token_ttl
            .as_deref()
            .map(|v| parse_positive_duration_field(&field("access_token_ttl"), v))
            .transpose()?;
        let refresh_token_ttl = raw
            .refresh_token_ttl
            .as_deref()
            .map(|v| parse_positive_duration_field(&field("refresh_token_ttl"), v))
            .transpose()?;
        if raw.scopes.len() > crate::domain::MAX_SCOPES {
            return Err(Error::ConfigError {
                detail: format!(
                    "{}: at most {} scopes are allowed",
                    field("scopes"),
                    crate::domain::MAX_SCOPES
                ),
            });
        }
        let mut scopes: Vec<String> = Vec::with_capacity(raw.scopes.len());
        for scope in raw.scopes {
            if crate::domain::validate_scope_token(&scope).is_err() {
                return Err(Error::ConfigError {
                    detail: format!(
                        "{}: {scope:?} is not an RFC 6749 scope-token (1-128 printable ASCII \
                         characters excluding space, '\"', and '\\')",
                        field("scopes")
                    ),
                });
            }
            if scopes.contains(&scope) {
                return Err(Error::ConfigError {
                    detail: format!("{}: duplicate scope {scope:?}", field("scopes")),
                });
            }
            scopes.push(scope);
        }
        scopes.sort();
        Ok(Self {
            uri,
            access_token_ttl,
            refresh_token_ttl,
            scopes,
        })
    }

    /// This profile's access-token TTL, falling back to `[token]`.
    pub fn effective_access_token_ttl(&self, token: &TokenConfig) -> std::time::Duration {
        self.access_token_ttl.unwrap_or(token.access_token_ttl)
    }

    /// This profile's refresh-token (family) TTL, falling back to `[token]`.
    pub fn effective_refresh_token_ttl(&self, token: &TokenConfig) -> std::time::Duration {
        self.refresh_token_ttl.unwrap_or(token.refresh_token_ttl)
    }
}

/// Whether the direct ID-token grant is served when `[grants]` is absent from config.
/// The compiled default keeps the grant **off**: an operator who never asks for the
/// direct grant serves no new public surface and gains the replay protection this
/// switch gates by default. See `06-configuration.md` → Sections → `[grants]`.
pub const DEFAULT_GRANTS_ID_TOKEN: bool = false;

/// Default for `[grants] nonce_ttl` when the key is absent: how long a nonce minted for
/// the direct ID-token grant remains claimable. A humantime duration string parsed the
/// same way as the `[token]` TTLs. See `06-configuration.md` → Defaults summary.
pub const DEFAULT_NONCE_TTL: &str = "10m";

/// Default for `[grants] max_assertion_lifetime` when the key is absent: the ceiling on
/// an accepted provider ID token's remaining lifetime, so a replay marker always outlives
/// the assertion it guards. A humantime duration string.
/// See `06-configuration.md` → Defaults summary.
pub const DEFAULT_MAX_ASSERTION_LIFETIME: &str = "1h";

/// Serde mirror of `[grants]`, resolved into [`GrantsConfig`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RawGrantsConfig {
    pub id_token: bool,
    pub nonce_ttl: String,
    pub max_assertion_lifetime: String,
}

impl Default for RawGrantsConfig {
    fn default() -> Self {
        Self {
            id_token: DEFAULT_GRANTS_ID_TOKEN,
            nonce_ttl: DEFAULT_NONCE_TTL.to_string(),
            max_assertion_lifetime: DEFAULT_MAX_ASSERTION_LIFETIME.to_string(),
        }
    }
}

/// Which grants `/token` serves and the replay-protection parameters of the direct
/// ID-token grant. The authorization-code and refresh-token grants are always served and
/// have no switch; only the direct ID-token grant — whose credential is a transferable
/// bearer assertion — is opt-in. Both durations are narrowed at load, so an unparseable
/// value fails config resolution rather than being absorbed until first use.
/// See `06-configuration.md` → Sections → `[grants]`.
#[derive(Debug, Clone)]
pub struct GrantsConfig {
    /// Whether the direct ID-token grant is served at all. Defaults to
    /// [`DEFAULT_GRANTS_ID_TOKEN`] (`false`), keeping the grant off unless an operator
    /// explicitly enables it.
    pub id_token: bool,
    /// How long a nonce minted for the direct ID-token grant remains claimable.
    /// Defaults to [`DEFAULT_NONCE_TTL`].
    pub nonce_ttl: std::time::Duration,
    /// The ceiling on the remaining lifetime an accepted provider ID token may carry;
    /// an assertion with longer to live is refused. Defaults to
    /// [`DEFAULT_MAX_ASSERTION_LIFETIME`].
    pub max_assertion_lifetime: std::time::Duration,
}

impl GrantsConfig {
    fn resolve(raw: RawGrantsConfig) -> Result<Self, Error> {
        Ok(Self {
            id_token: raw.id_token,
            nonce_ttl: parse_duration_field("grants.nonce_ttl", &raw.nonce_ttl)?,
            max_assertion_lifetime: parse_duration_field(
                "grants.max_assertion_lifetime",
                &raw.max_assertion_lifetime,
            )?,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RawAuditConfig {
    pub adapter: String,
    pub blocking_threshold: String,
    pub emit_threshold: String,
    /// Mandatory security audit failure policy: `observe` or `enforce`.
    pub durability: String,
    pub sqs: Option<RawSqsAuditConfig>,
}

impl Default for RawAuditConfig {
    fn default() -> Self {
        Self {
            adapter: String::new(),
            blocking_threshold: String::new(),
            emit_threshold: String::new(),
            durability: "observe".to_string(),
            sqs: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditConfig {
    pub adapter: AuditAdapter,
    pub blocking_threshold: AuditSeverity,
    pub emit_threshold: AuditSeverity,
    /// Mandatory security audit failure policy: whether a failed mandatory
    /// emission is observed (logged, counted) or enforced (the request fails).
    pub durability: AuditDurability,
    pub sqs: Option<SqsAuditConfig>,
}

/// Closed domain for `audit.durability`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditDurability {
    Observe,
    Enforce,
}

impl AuditDurability {
    pub fn is_enforce(self) -> bool {
        matches!(self, Self::Enforce)
    }

    fn parse_field(field: &str, value: String) -> Result<Self, Error> {
        match value.as_str() {
            "observe" => Ok(Self::Observe),
            "enforce" => Ok(Self::Enforce),
            other => Err(Error::ConfigError {
                detail: format!("{field} {other:?} must be \"observe\" or \"enforce\""),
            }),
        }
    }
}

impl AuditConfig {
    fn resolve(raw: RawAuditConfig) -> Result<Self, Error> {
        Ok(Self {
            adapter: AuditAdapter::parse_field("audit.adapter", raw.adapter)?,
            blocking_threshold: parse_audit_severity_field(
                "audit.blocking_threshold",
                raw.blocking_threshold,
            )?,
            emit_threshold: parse_audit_severity_field("audit.emit_threshold", raw.emit_threshold)?,
            durability: AuditDurability::parse_field("audit.durability", raw.durability)?,
            sqs: raw.sqs.map(SqsAuditConfig::resolve).transpose()?,
        })
    }
}

fn parse_audit_severity_field(field: &str, value: String) -> Result<AuditSeverity, Error> {
    crate::service::parse_severity(&value).ok_or_else(|| Error::ConfigError {
        detail: format!("{field}: invalid audit severity {value:?}"),
    })
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawSqsAuditConfig {
    pub queue_url: String,
    pub region: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SqsAuditConfig {
    pub queue_url: String,
    pub region: Option<String>,
}

impl SqsAuditConfig {
    fn resolve(raw: RawSqsAuditConfig) -> Result<Self, Error> {
        Ok(Self {
            queue_url: NonEmptyString::parse_field("audit.sqs.queue_url", raw.queue_url)?
                .into_inner(),
            region: raw.region,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawKeyManagerConfig {
    /// Unset unless a config source names an adapter: there is no default
    /// signing adapter, so an unset value is never mistaken for a choice.
    pub adapter: Option<String>,
    pub kms: Option<RawKmsConfig>,
    pub local: Option<RawLocalKeyConfig>,
    /// Additional public keys to publish, by label. A map rather than a list so
    /// entries merge across config layers and are reachable from
    /// `OIDC_EXCHANGE__…` variables.
    #[serde(default)]
    pub verification_keys: BTreeMap<String, RawVerificationKeyConfig>,
}

#[derive(Debug, Clone)]
pub struct KeyManagerConfig {
    /// `None` when no config source set `key_manager.adapter`. Only a role that
    /// never signs or verifies (`admin` without `operator_token`) runs without one.
    pub adapter: Option<KeyManagerAdapter>,
    pub kms: Option<KmsConfig>,
    pub local: Option<LocalKeyConfig>,
    /// Public keys published beside the signing key. They verify and never sign.
    pub verification_keys: Vec<VerificationKeyConfig>,
}

/// Upper bound on configured verify-only keys. A rotation needs one or two; with
/// the signing key this stays within the nine advertised algorithms the admin UI
/// accepts.
pub const MAX_VERIFICATION_KEYS: usize = 8;

impl KeyManagerConfig {
    fn resolve(raw: RawKeyManagerConfig) -> Result<Self, Error> {
        let resolved = Self {
            adapter: raw
                .adapter
                .map(|adapter| KeyManagerAdapter::parse_field("key_manager.adapter", adapter))
                .transpose()?,
            kms: raw.kms.map(KmsConfig::resolve).transpose()?,
            local: raw.local.map(LocalKeyConfig::resolve).transpose()?,
            verification_keys: raw
                .verification_keys
                .into_iter()
                .map(|(name, key)| VerificationKeyConfig::resolve(&name, key))
                .collect::<Result<Vec<_>, Error>>()?,
        };
        resolved.validate_published_keys()?;
        Ok(resolved)
    }

    /// The signing key's `kid` and algorithm under the selected adapter, or
    /// `None` when that adapter's section is absent.
    pub fn signing_key(&self) -> Option<(&str, SigningAlgorithm)> {
        match self.adapter {
            Some(KeyManagerAdapter::Local) => {
                self.local.as_ref().map(|k| (k.kid.as_ref(), k.algorithm))
            }
            Some(KeyManagerAdapter::Kms) => {
                self.kms.as_ref().map(|k| (k.kid.as_ref(), k.algorithm))
            }
            None => None,
        }
    }

    /// A verifier selects a key by `kid`, so every published `kid` must be
    /// distinct or tokens would be checked against the wrong key.
    fn validate_published_keys(&self) -> Result<(), Error> {
        let count = self.verification_keys.len();
        if count > MAX_VERIFICATION_KEYS {
            return Err(Error::ConfigError {
                detail: format!(
                    "key_manager.verification_keys: at most {MAX_VERIFICATION_KEYS} keys may be \
                     configured, got {count}"
                ),
            });
        }
        let mut kids: std::collections::BTreeSet<&str> =
            self.signing_key().map(|(kid, _)| kid).into_iter().collect();
        for key in &self.verification_keys {
            if !kids.insert(key.kid.as_ref()) {
                return Err(Error::ConfigError {
                    detail: format!(
                        "key_manager.verification_keys: kid {:?} is already used by another \
                         published key",
                        key.kid.as_ref()
                    ),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawVerificationKeyConfig {
    pub kid: String,
    pub algorithm: String,
    pub public_key_path: String,
}

/// A public key that is published and accepted for verification but never signs.
#[derive(Debug, Clone)]
pub struct VerificationKeyConfig {
    pub kid: NonEmptyString,
    pub algorithm: SigningAlgorithm,
    pub public_key_path: NonEmptyString,
}

impl VerificationKeyConfig {
    fn resolve(name: &str, raw: RawVerificationKeyConfig) -> Result<Self, Error> {
        let field = |key: &str| format!("key_manager.verification_keys.{name}.{key}");
        Ok(Self {
            kid: NonEmptyString::parse_field(&field("kid"), raw.kid)?,
            algorithm: SigningAlgorithm::parse_verification_field(
                &field("algorithm"),
                raw.algorithm,
            )?,
            public_key_path: NonEmptyString::parse_field(
                &field("public_key_path"),
                raw.public_key_path,
            )?,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawKmsConfig {
    pub key_id: String,
    pub algorithm: String,
    pub kid: String,
}

#[derive(Debug, Clone)]
pub struct KmsConfig {
    pub key_id: NonEmptyString,
    pub algorithm: SigningAlgorithm,
    pub kid: NonEmptyString,
}

impl KmsConfig {
    fn resolve(raw: RawKmsConfig) -> Result<Self, Error> {
        Ok(Self {
            key_id: NonEmptyString::parse_field("key_manager.kms.key_id", raw.key_id)?,
            algorithm: SigningAlgorithm::parse_kms_field(
                "key_manager.kms.algorithm",
                raw.algorithm,
            )?,
            kid: NonEmptyString::parse_field("key_manager.kms.kid", raw.kid)?,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawLocalKeyConfig {
    pub private_key_path: String,
    pub algorithm: String,
    pub kid: String,
}

#[derive(Debug, Clone)]
pub struct LocalKeyConfig {
    pub private_key_path: NonEmptyString,
    pub algorithm: SigningAlgorithm,
    pub kid: NonEmptyString,
}

impl LocalKeyConfig {
    fn resolve(raw: RawLocalKeyConfig) -> Result<Self, Error> {
        Ok(Self {
            private_key_path: NonEmptyString::parse_field(
                "key_manager.local.private_key_path",
                raw.private_key_path,
            )?,
            algorithm: SigningAlgorithm::parse_local_field(
                "key_manager.local.algorithm",
                raw.algorithm,
            )?,
            kid: NonEmptyString::parse_field("key_manager.local.kid", raw.kid)?,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawRepositoryConfig {
    /// Unset unless a config source names an adapter: there is no default
    /// store, so an unset value is never mistaken for a choice.
    pub adapter: Option<String>,
    pub dynamodb: Option<RawDynamoConfig>,
    pub postgres: Option<RawPostgresConfig>,
    pub sqlite: Option<RawSqliteConfig>,
}

#[derive(Debug, Clone)]
pub struct RepositoryConfig {
    /// `None` when no config source set `repository.adapter`; the server refuses
    /// to start without one.
    pub adapter: Option<RepositoryAdapter>,
    pub dynamodb: Option<DynamoConfig>,
    pub postgres: Option<PostgresConfig>,
    pub sqlite: Option<SqliteConfig>,
}

impl RepositoryConfig {
    fn resolve(raw: RawRepositoryConfig) -> Result<Self, Error> {
        Ok(Self {
            adapter: raw
                .adapter
                .map(|adapter| RepositoryAdapter::parse_field("repository.adapter", adapter))
                .transpose()?,
            dynamodb: raw.dynamodb.map(DynamoConfig::resolve).transpose()?,
            postgres: raw.postgres.map(PostgresConfig::resolve).transpose()?,
            sqlite: raw.sqlite.map(SqliteConfig::resolve).transpose()?,
        })
    }
}

/// Default for `[session_repository] cleanup_interval`: how often the
/// long-lived runtimes' session reaper calls `cleanup_expired_sessions` to
/// sweep expired sessions and retirement records. On the natively-expiring
/// stores (DynamoDB TTL, Valkey key expiry) the sweep is a cheap backstop. See
/// `06-configuration.md` → Defaults summary.
pub const DEFAULT_SESSION_CLEANUP_INTERVAL: &str = "1h";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RawSessionRepositoryConfig {
    pub adapter: Option<String>,
    pub valkey: Option<RawValkeyConfig>,
    pub lmdb: Option<RawLmdbConfig>,
    /// Duration string setting how often the long-lived runtimes' reaper calls
    /// `cleanup_expired_sessions` to sweep expired sessions and retirement
    /// records. Narrowed at load: strictly positive.
    pub cleanup_interval: String,
}

impl Default for RawSessionRepositoryConfig {
    fn default() -> Self {
        Self {
            adapter: None,
            valkey: None,
            lmdb: None,
            cleanup_interval: DEFAULT_SESSION_CLEANUP_INTERVAL.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionRepositoryConfig {
    pub adapter: Option<SessionRepositoryAdapter>,
    pub valkey: Option<ValkeyConfig>,
    pub lmdb: Option<LmdbConfig>,
    /// How often the long-lived runtimes' session reaper sweeps expired
    /// sessions and retirement records. Strictly positive.
    pub cleanup_interval: std::time::Duration,
}

impl SessionRepositoryConfig {
    /// The cleanup interval in seconds, for the reaper's tick arithmetic.
    pub fn cleanup_interval_secs(&self) -> u64 {
        self.cleanup_interval.as_secs()
    }
}

pub const DEFAULT_RATE_LIMIT_MAX_ENTRIES: usize = 10_000;
pub const MIN_RATE_LIMIT_MAX_ENTRIES: usize = 1;
pub const MAX_RATE_LIMIT_MAX_ENTRIES: usize = 100_000;
pub const MIN_RATE_LIMIT_WINDOW_SECS: u64 = 1;
pub const MAX_RATE_LIMIT_WINDOW_SECS: u64 = 24 * 60 * 60;
pub const MIN_RATE_LIMIT_MAX_CONCURRENT_REQUESTS: usize = 1;
pub const MAX_RATE_LIMIT_MAX_CONCURRENT_REQUESTS: usize = 4_096;
pub const MAX_RATE_LIMIT_BUDGET: u64 = 1_000_000;

/// Serde mirror of `[rate_limit]`, resolved into [`RateLimitConfig`].
/// A scope budget of zero intentionally disables that scope.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RawRateLimitConfig {
    pub enabled: bool,
    pub store: String,
    pub window: String,
    pub per_ip: u64,
    pub per_ip_failures: u64,
    pub per_subject: u64,
    pub per_provider: u64,
    pub max_concurrent_requests: usize,
    pub max_entries: usize,
}

impl Default for RawRateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            store: "in_process".to_string(),
            window: "1m".to_string(),
            per_ip: 60,
            per_ip_failures: 10,
            per_subject: 10,
            per_provider: 600,
            max_concurrent_requests: 256,
            max_entries: DEFAULT_RATE_LIMIT_MAX_ENTRIES,
        }
    }
}

adapter_domain! {
    /// Closed domain for `rate_limit.store`.
    pub enum RateLimitStore {
        InProcess => "in_process",
        None => "none",
    }
}

/// Fixed-window rate-limit settings, narrowed at load. A scope budget of zero
/// intentionally disables that scope.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub store: RateLimitStore,
    pub window: std::time::Duration,
    pub per_ip: u64,
    pub per_ip_failures: u64,
    pub per_subject: u64,
    pub per_provider: u64,
    pub max_concurrent_requests: usize,
    pub max_entries: usize,
}

impl RateLimitConfig {
    fn resolve(raw: RawRateLimitConfig) -> Result<Self, Error> {
        let store = RateLimitStore::parse_field("rate_limit.store", raw.store)?;
        if raw.enabled && store == RateLimitStore::None {
            return Err(Error::ConfigError {
                detail: "rate_limit.store must be \"in_process\" when rate_limit.enabled is true"
                    .to_string(),
            });
        }
        let window = parse_duration_field("rate_limit.window", &raw.window)?;
        if !(MIN_RATE_LIMIT_WINDOW_SECS..=MAX_RATE_LIMIT_WINDOW_SECS).contains(&window.as_secs()) {
            return Err(Error::ConfigError {
                detail: format!(
                    "rate_limit.window must be between {MIN_RATE_LIMIT_WINDOW_SECS}s and {MAX_RATE_LIMIT_WINDOW_SECS}s"
                ),
            });
        }
        if !(MIN_RATE_LIMIT_MAX_ENTRIES..=MAX_RATE_LIMIT_MAX_ENTRIES).contains(&raw.max_entries) {
            return Err(Error::ConfigError {
                detail: format!(
                    "rate_limit.max_entries must be between {MIN_RATE_LIMIT_MAX_ENTRIES} and {MAX_RATE_LIMIT_MAX_ENTRIES}"
                ),
            });
        }
        if !(MIN_RATE_LIMIT_MAX_CONCURRENT_REQUESTS..=MAX_RATE_LIMIT_MAX_CONCURRENT_REQUESTS)
            .contains(&raw.max_concurrent_requests)
        {
            return Err(Error::ConfigError {
                detail: format!(
                    "rate_limit.max_concurrent_requests must be between {MIN_RATE_LIMIT_MAX_CONCURRENT_REQUESTS} and {MAX_RATE_LIMIT_MAX_CONCURRENT_REQUESTS}"
                ),
            });
        }
        for (field, budget) in [
            ("rate_limit.per_ip", raw.per_ip),
            ("rate_limit.per_ip_failures", raw.per_ip_failures),
            ("rate_limit.per_subject", raw.per_subject),
            ("rate_limit.per_provider", raw.per_provider),
        ] {
            if budget > MAX_RATE_LIMIT_BUDGET {
                return Err(Error::ConfigError {
                    detail: format!(
                        "{field} must be between 0 (disabled) and {MAX_RATE_LIMIT_BUDGET}"
                    ),
                });
            }
        }
        Ok(Self {
            enabled: raw.enabled,
            store,
            window,
            per_ip: raw.per_ip,
            per_ip_failures: raw.per_ip_failures,
            per_subject: raw.per_subject,
            per_provider: raw.per_provider,
            max_concurrent_requests: raw.max_concurrent_requests,
            max_entries: raw.max_entries,
        })
    }
}

impl SessionRepositoryConfig {
    fn resolve(raw: RawSessionRepositoryConfig) -> Result<Self, Error> {
        Ok(Self {
            adapter: raw
                .adapter
                .map(|adapter| {
                    SessionRepositoryAdapter::parse_field("session_repository.adapter", adapter)
                })
                .transpose()?,
            valkey: raw.valkey.map(ValkeyConfig::resolve).transpose()?,
            lmdb: raw.lmdb.map(LmdbConfig::resolve).transpose()?,
            cleanup_interval: parse_positive_duration_field(
                "session_repository.cleanup_interval",
                &raw.cleanup_interval,
            )?,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawDynamoConfig {
    pub table_name: String,
    pub region: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DynamoConfig {
    pub table_name: NonEmptyString,
    pub region: Option<String>,
}

impl DynamoConfig {
    fn resolve(raw: RawDynamoConfig) -> Result<Self, Error> {
        Ok(Self {
            table_name: NonEmptyString::parse_field(
                "repository.dynamodb.table_name",
                raw.table_name,
            )?,
            region: raw.region,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawPostgresConfig {
    #[serde(deserialize_with = "secret_string")]
    pub url: String,
    pub max_connections: Option<u32>,
    pub run_migrations: Option<bool>,
}

#[derive(Clone)]
pub struct PostgresConfig {
    pub url: NonEmptyString,
    pub max_connections: Option<u32>,
    pub run_migrations: Option<bool>,
}

/// The connection string carries the database password, as a URL or in
/// `key=value` form, so it is never printed.
impl std::fmt::Debug for PostgresConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresConfig")
            .field("url", &REDACTED)
            .field("max_connections", &self.max_connections)
            .field("run_migrations", &self.run_migrations)
            .finish()
    }
}

impl PostgresConfig {
    fn resolve(raw: RawPostgresConfig) -> Result<Self, Error> {
        Ok(Self {
            url: NonEmptyString::parse_field("repository.postgres.url", raw.url)?,
            max_connections: raw.max_connections,
            run_migrations: raw.run_migrations,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawSqliteConfig {
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct SqliteConfig {
    pub path: NonEmptyString,
}

impl SqliteConfig {
    fn resolve(raw: RawSqliteConfig) -> Result<Self, Error> {
        Ok(Self {
            path: NonEmptyString::parse_field("repository.sqlite.path", raw.path)?,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawValkeyConfig {
    #[serde(deserialize_with = "secret_string")]
    pub url: String,
    pub key_prefix: Option<String>,
}

#[derive(Clone)]
pub struct ValkeyConfig {
    pub url: NonEmptyString,
    pub key_prefix: Option<String>,
}

/// The connection URL carries the store's password, so it is never printed.
impl std::fmt::Debug for ValkeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyConfig")
            .field("url", &REDACTED)
            .field("key_prefix", &self.key_prefix)
            .finish()
    }
}

impl ValkeyConfig {
    fn resolve(raw: RawValkeyConfig) -> Result<Self, Error> {
        Ok(Self {
            url: NonEmptyString::parse_field("session_repository.valkey.url", raw.url)?,
            key_prefix: raw.key_prefix,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawLmdbConfig {
    pub path: String,
    pub max_size_mb: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct LmdbConfig {
    pub path: NonEmptyString,
    pub max_size_mb: Option<u64>,
}

impl LmdbConfig {
    fn resolve(raw: RawLmdbConfig) -> Result<Self, Error> {
        Ok(Self {
            path: NonEmptyString::parse_field("session_repository.lmdb.path", raw.path)?,
            max_size_mb: raw.max_size_mb,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawUserSyncConfig {
    pub enabled: bool,
    pub adapter: Option<String>,
    pub webhook: Option<RawWebhookConfig>,
}

#[derive(Debug, Clone)]
pub struct UserSyncConfig {
    pub enabled: bool,
    pub adapter: Option<UserSyncAdapter>,
    pub webhook: Option<WebhookConfig>,
}

impl UserSyncConfig {
    fn resolve(raw: RawUserSyncConfig) -> Result<Self, Error> {
        Ok(Self {
            enabled: raw.enabled,
            adapter: raw
                .adapter
                .map(|adapter| UserSyncAdapter::parse_field("user_sync.adapter", adapter))
                .transpose()?,
            webhook: raw.webhook.map(WebhookConfig::resolve).transpose()?,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawWebhookConfig {
    pub url: String,
    #[serde(deserialize_with = "secret_string")]
    pub secret: String,
    pub timeout: Option<String>,
    pub retries: Option<u32>,
}

#[derive(Clone)]
pub struct WebhookConfig {
    pub url: HttpsUrl,
    /// HMAC key for outbound webhook signatures: validated non-empty at load
    /// and wrapped so the configured value cannot be formatted.
    pub secret: Secret<String>,
    pub timeout: Option<std::time::Duration>,
    pub retries: Option<u32>,
}

impl WebhookConfig {
    fn resolve(raw: RawWebhookConfig) -> Result<Self, Error> {
        Ok(Self {
            url: HttpsUrl::parse_field("user_sync.webhook.url", raw.url)?,
            secret: Secret::new(
                NonEmptyString::parse_field("user_sync.webhook.secret", raw.secret)?
                    .as_str()
                    .to_string(),
            ),
            timeout: raw
                .timeout
                .map(|timeout| parse_duration_field("user_sync.webhook.timeout", &timeout))
                .transpose()?,
            retries: raw.retries,
        })
    }

    pub fn effective_retries(&self) -> u32 {
        let configured = self.retries.unwrap_or(DEFAULT_WEBHOOK_RETRIES);
        if configured > MAX_WEBHOOK_RETRIES {
            tracing::warn!(
                configured_retries = configured,
                clamped_retries = MAX_WEBHOOK_RETRIES,
                "user_sync.webhook.retries exceeds the maximum of {MAX_WEBHOOK_RETRIES}; clamping"
            );
            MAX_WEBHOOK_RETRIES
        } else {
            configured
        }
    }
}

impl std::fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookConfig")
            .field("url", &self.url)
            .field("secret", &REDACTED)
            .field("timeout", &self.timeout)
            .field("retries", &self.retries)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawTelemetryConfig {
    pub enabled: bool,
    pub exporter: String,
    pub endpoint: Option<String>,
    pub service_name: Option<String>,
    pub sample_rate: Option<f64>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub exporter: TelemetryExporter,
    pub endpoint: Option<HttpsUrl>,
    pub service_name: Option<NonEmptyString>,
    pub sample_rate: Option<f64>,
    pub protocol: Option<NonEmptyString>,
}

impl TelemetryConfig {
    fn resolve(raw: RawTelemetryConfig) -> Result<Self, Error> {
        Ok(Self {
            enabled: raw.enabled,
            exporter: TelemetryExporter::parse_field("telemetry.exporter", raw.exporter)?,
            endpoint: raw
                .endpoint
                .map(|endpoint| HttpsUrl::parse_field("telemetry.endpoint", endpoint))
                .transpose()?,
            service_name: raw
                .service_name
                .map(|service_name| {
                    NonEmptyString::parse_field("telemetry.service_name", service_name)
                })
                .transpose()?,
            sample_rate: raw.sample_rate,
            protocol: raw
                .protocol
                .map(|protocol| NonEmptyString::parse_field("telemetry.protocol", protocol))
                .transpose()?,
        })
    }
}

/// Default for `[internal_api] host` when the key is absent from config: the
/// admin listener is reachable only from an operator network, so it binds the
/// loopback interface unless an operator explicitly publishes it.
pub const DEFAULT_INTERNAL_API_HOST: &str = "127.0.0.1";

/// Default for `[internal_api] port` when the key is absent from config: one
/// above the public listener's 8080, so the two planes never collide by
/// accident.
pub const DEFAULT_INTERNAL_API_PORT: u16 = 8081;

/// Host values that bind every interface. When either listener binds one of
/// these, a same-port admin listener collides with the public listener on at
/// least one interface, so the pair is rejected rather than discovered as an
/// `EADDRINUSE` at bind time (or worse, silently shared).
const WILDCARD_LISTENER_HOSTS: [&str; 3] = ["0.0.0.0", "::", "[::]"];

/// Whether an admin listener at (`admin_host`, `admin_port`) can share the
/// public listener's socket at (`public_host`, `public_port`).
///
/// Two listeners collide when their host/port pairs are identical, or when
/// their ports are equal and either side binds a wildcard host — a wildcard
/// listener covers every specific interface, so `0.0.0.0:8081` and
/// `127.0.0.1:8081` cannot coexist. Different ports never collide.
pub fn listeners_collide(
    public_host: &str,
    public_port: u16,
    admin_host: &str,
    admin_port: u16,
) -> bool {
    if public_port != admin_port {
        return false;
    }
    if public_host == admin_host {
        return true;
    }
    WILDCARD_LISTENER_HOSTS.contains(&public_host) || WILDCARD_LISTENER_HOSTS.contains(&admin_host)
}

/// Whether the admin listener host is a loopback bind — the deployment shape
/// under which trusting a proxy-asserted mTLS-subject header is anchored by
/// reachability rather than faith.
fn admin_listener_is_loopback(host: &str) -> bool {
    match host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
    {
        Ok(addr) => addr.is_loopback(),
        Err(_) => host == "localhost",
    }
}

/// Minimum byte length for `internal_api.shared_secret` whenever the
/// shared-secret mechanism serves the internal API: 32 bytes (256 bits of
/// operator-chosen material), the floor below which offline guessing of the
/// constant-time comparison becomes a realistic project.
pub const MIN_SHARED_SECRET_BYTES: usize = 32;

/// Default audience a verified operator token must carry.
pub const DEFAULT_TOKEN_AUDIENCE: &str = "internal";

/// Default claim name a verified operator token must carry.
pub const DEFAULT_REQUIRED_CLAIM: &str = "role";

/// Default value [`DEFAULT_REQUIRED_CLAIM`] must carry on a verified operator token.
pub const DEFAULT_REQUIRED_VALUE: &str = "admin";

/// Default header the `mtls` mechanism reads the client-certificate subject from.
pub const DEFAULT_MTLS_SUBJECT_HEADER: &str = "x-client-cert-subject";

/// Default failed-authentication budget per peer before lockout.
pub const DEFAULT_MAX_AUTH_FAILURES: u64 = 5;

/// Default window over which failed operator authentications draw down the budget.
pub const DEFAULT_AUTH_FAILURE_WINDOW: &str = "1m";

/// Default lockout duration once the operator-auth failure budget is exhausted.
pub const DEFAULT_AUTH_LOCKOUT: &str = "5m";

/// Default TTL for the admin stats cache.
pub const DEFAULT_STATS_CACHE_TTL: &str = "60s";

/// Bounds for `internal_api.stats_cache_ttl`: at least 1s (a zero TTL turns
/// the cache into a per-request stampede) and at most one hour (stale stats
/// beyond that mislead more than they serve).
pub const MIN_STATS_CACHE_TTL_SECS: u64 = 1;
pub const MAX_STATS_CACHE_TTL_SECS: u64 = 3600;

/// Accept `auth_methods = ["a", "b"]` and the pre-hardening singular
/// `auth_method = "a"` (via the serde alias) as the same field: a bare string
/// is read as a one-element list.
fn string_or_seq_string<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StringOrSeqVisitor;

    impl<'de> serde::de::Visitor<'de> for StringOrSeqVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a string or a list of strings")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(vec![value.to_string()])
        }

        fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
        where
            S: serde::de::SeqAccess<'de>,
        {
            let mut values = Vec::new();
            while let Some(value) = seq.next_element::<String>()? {
                values.push(value);
            }
            Ok(values)
        }
    }

    deserializer.deserialize_any(StringOrSeqVisitor)
}

/// Deserialize a setting that holds a secret (a shared secret, a password, a
/// connection string). A value of another type is refused without repeating
/// it: serde's own "invalid type" message quotes the value it got, so a secret
/// written as a bare number, or set through an environment variable whose
/// value parses as a number or a boolean, would reach the error otherwise.
fn secret_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct SecretStringVisitor;

    impl SecretStringVisitor {
        fn refuse<E: serde::de::Error>(self) -> Result<String, E> {
            Err(E::invalid_type(
                serde::de::Unexpected::Other("a value that is not a string (not shown)"),
                &self,
            ))
        }
    }

    impl<'de> serde::de::Visitor<'de> for SecretStringVisitor {
        type Value = String;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a string")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<String, E> {
            Ok(value.to_string())
        }

        fn visit_string<E: serde::de::Error>(self, value: String) -> Result<String, E> {
            Ok(value)
        }

        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<String, E> {
            self.refuse()
        }

        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<String, E> {
            self.refuse()
        }

        fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<String, E> {
            self.refuse()
        }

        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<String, E> {
            self.refuse()
        }

        fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<String, E> {
            self.refuse()
        }

        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<String, E> {
            self.refuse()
        }

        fn visit_bytes<E: serde::de::Error>(self, _: &[u8]) -> Result<String, E> {
            self.refuse()
        }
    }

    deserializer.deserialize_string(SecretStringVisitor)
}

/// [`secret_string`] for an optional setting; an absent key stays `None`
/// through `#[serde(default)]`.
fn optional_secret_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    secret_string(deserializer).map(Some)
}

/// Configuration for the `mtls` mechanism: the proxy header carrying the
/// client-certificate subject.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct MtlsConfig {
    pub subject_header: String,
}

impl Default for MtlsConfig {
    fn default() -> Self {
        Self {
            subject_header: DEFAULT_MTLS_SUBJECT_HEADER.to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RawInternalApiConfig {
    pub enabled: bool,
    /// Host for the dedicated admin listener.
    pub host: String,
    /// Port for the dedicated admin listener.
    pub port: u16,
    /// Enabled authentication mechanisms, tried in the order given. The
    /// singular `auth_method = "..."` key from pre-hardening deployments is
    /// still accepted and read as a one-element list (the `alias`); both
    /// spellings in one file fail the load as a duplicate field rather than
    /// silently picking one.
    #[serde(
        default,
        alias = "auth_method",
        deserialize_with = "string_or_seq_string"
    )]
    pub auth_methods: Vec<String>,
    #[serde(default, deserialize_with = "optional_secret_string")]
    pub shared_secret: Option<String>,
    /// Audience a verified operator token must carry.
    pub token_audience: String,
    /// Claim name a verified operator token must carry.
    pub required_claim: String,
    /// Value `required_claim` must carry on a verified operator token.
    pub required_value: String,
    pub mtls: Option<MtlsConfig>,
    /// Failed-authentication budget per peer before lockout.
    pub max_auth_failures: u64,
    /// Window over which failed attempts draw down the budget (humantime).
    pub auth_failure_window: String,
    /// Lockout duration once the failure budget is exhausted (humantime).
    pub auth_lockout: String,
    /// TTL for the admin stats cache (humantime).
    pub stats_cache_ttl: String,
}

impl Default for RawInternalApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: DEFAULT_INTERNAL_API_HOST.to_string(),
            port: DEFAULT_INTERNAL_API_PORT,
            auth_methods: Vec::new(),
            shared_secret: None,
            token_audience: DEFAULT_TOKEN_AUDIENCE.to_string(),
            required_claim: DEFAULT_REQUIRED_CLAIM.to_string(),
            required_value: DEFAULT_REQUIRED_VALUE.to_string(),
            mtls: None,
            max_auth_failures: DEFAULT_MAX_AUTH_FAILURES,
            auth_failure_window: DEFAULT_AUTH_FAILURE_WINDOW.to_string(),
            auth_lockout: DEFAULT_AUTH_LOCKOUT.to_string(),
            stats_cache_ttl: DEFAULT_STATS_CACHE_TTL.to_string(),
        }
    }
}

#[derive(Clone)]
pub struct InternalApiConfig {
    pub enabled: bool,
    /// Host for the dedicated admin listener. Defaults to
    /// [`DEFAULT_INTERNAL_API_HOST`] so publishing the admin plane is an
    /// explicit configuration act.
    pub host: String,
    /// Port for the dedicated admin listener. Defaults to
    /// [`DEFAULT_INTERNAL_API_PORT`]. `Config::resolve` rejects a
    /// role = "all" config whose admin listener collides with the public
    /// socket.
    pub port: u16,
    /// Enabled authentication mechanisms, tried in the order given. Empty is
    /// rejected at load whenever the internal API is served: a served admin
    /// plane with no way in would answer every request with `not_configured`
    /// forever.
    pub auth_methods: Vec<InternalAuthMethod>,
    /// Compatibility shared secret for the `shared_secret` mechanism;
    /// redacted in `Debug` and wrapped so the configured value cannot be
    /// formatted. Required (at [`MIN_SHARED_SECRET_BYTES`] bytes) whenever
    /// that mechanism is enabled and the internal API is served.
    pub shared_secret: Option<Secret<String>>,
    /// Audience a verified operator token must carry. Only meaningful when
    /// `operator_token` is among `auth_methods`.
    pub token_audience: String,
    /// Claim name a verified operator token must carry.
    pub required_claim: String,
    /// Value [`Self::required_claim`] must carry on a verified operator token.
    pub required_value: String,
    /// Configuration for the `mtls` mechanism (the proxy header carrying the
    /// client-certificate subject).
    pub mtls: Option<MtlsConfig>,
    /// Failed-authentication budget per peer before lockout.
    pub max_auth_failures: u64,
    /// Window over which failed attempts draw down the budget.
    pub auth_failure_window: std::time::Duration,
    /// Lockout duration once the failure budget is exhausted.
    pub auth_lockout: std::time::Duration,
    /// TTL for the admin stats cache. Bounded to
    /// `MIN_STATS_CACHE_TTL_SECS..=MAX_STATS_CACHE_TTL_SECS` at load.
    pub stats_cache_ttl: std::time::Duration,
}

impl std::fmt::Debug for InternalApiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalApiConfig")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("auth_methods", &self.auth_methods)
            .field(
                "shared_secret",
                &self.shared_secret.as_ref().map(|_| REDACTED),
            )
            .field("token_audience", &self.token_audience)
            .field("required_claim", &self.required_claim)
            .field("required_value", &self.required_value)
            .field("mtls", &self.mtls)
            .field("max_auth_failures", &self.max_auth_failures)
            .field("auth_failure_window", &self.auth_failure_window)
            .field("auth_lockout", &self.auth_lockout)
            .field("stats_cache_ttl", &self.stats_cache_ttl)
            .finish()
    }
}

impl InternalApiConfig {
    fn resolve(raw: RawInternalApiConfig) -> Result<Self, Error> {
        let mut auth_methods = Vec::with_capacity(raw.auth_methods.len());
        for method in raw.auth_methods {
            let parsed = InternalAuthMethod::parse_field("internal_api.auth_methods", method)?;
            if auth_methods.contains(&parsed) {
                return Err(Error::ConfigError {
                    detail: format!(
                        "internal_api.auth_methods lists {:?} more than once",
                        parsed.as_str()
                    ),
                });
            }
            auth_methods.push(parsed);
        }

        let stats_cache_ttl =
            parse_positive_duration_field("internal_api.stats_cache_ttl", &raw.stats_cache_ttl)?;
        let stats_cache_secs = stats_cache_ttl.as_secs();
        if stats_cache_secs < MIN_STATS_CACHE_TTL_SECS {
            return Err(Error::ConfigError {
                detail: format!(
                    "internal_api.stats_cache_ttl must be at least                      {MIN_STATS_CACHE_TTL_SECS}s (got {stats_cache_secs}s)"
                ),
            });
        }
        if stats_cache_secs > MAX_STATS_CACHE_TTL_SECS {
            // The bound is stated, never any cached value.
            return Err(Error::ConfigError {
                detail: format!(
                    "internal_api.stats_cache_ttl exceeds the maximum of                      {MAX_STATS_CACHE_TTL_SECS}s (got {stats_cache_secs}s)"
                ),
            });
        }

        Ok(Self {
            enabled: raw.enabled,
            host: raw.host,
            port: raw.port,
            auth_methods,
            shared_secret: raw
                .shared_secret
                .map(|shared_secret| {
                    NonEmptyString::parse_field("internal_api.shared_secret", shared_secret)
                        .map(|secret| Secret::new(secret.as_str().to_string()))
                })
                .transpose()?,
            token_audience: raw.token_audience,
            required_claim: raw.required_claim,
            required_value: raw.required_value,
            mtls: raw.mtls,
            max_auth_failures: raw.max_auth_failures,
            auth_failure_window: parse_positive_duration_field(
                "internal_api.auth_failure_window",
                &raw.auth_failure_window,
            )?,
            auth_lockout: parse_positive_duration_field(
                "internal_api.auth_lockout",
                &raw.auth_lockout,
            )?,
            stats_cache_ttl,
        })
    }

    /// Whether the unattributed shared-secret compatibility mechanism is enabled.
    pub fn uses_shared_secret(&self) -> bool {
        self.auth_methods
            .contains(&InternalAuthMethod::SharedSecret)
    }

    /// Whether the named-principal operator-token mechanism is enabled.
    pub fn uses_operator_token(&self) -> bool {
        self.auth_methods
            .contains(&InternalAuthMethod::OperatorToken)
    }

    /// Whether the proxy-asserted mTLS-subject mechanism is enabled.
    pub fn uses_mtls(&self) -> bool {
        self.auth_methods.contains(&InternalAuthMethod::Mtls)
    }

    /// Whether the shared secret is the *only* enabled mechanism — the state
    /// every deployment should migrate away from; warned about at startup.
    pub fn shared_secret_is_only_mechanism(&self) -> bool {
        self.auth_methods.len() == 1 && self.uses_shared_secret()
    }

    /// The `host:port` string the admin listener binds under the hyper
    /// runtime, asserted non-empty so a misconfigured host can never produce
    /// a degenerate bind address.
    pub fn bind_address(&self) -> String {
        assert!(
            !self.host.is_empty(),
            "internal_api.host must be non-empty before a bind address is composed"
        );
        format!("{}:{}", self.host, self.port)
    }

    /// The header name the `mtls` mechanism reads its subject from, resolved
    /// against the default.
    pub fn mtls_subject_header(&self) -> &str {
        match &self.mtls {
            Some(cfg) => cfg.subject_header.as_str(),
            None => DEFAULT_MTLS_SUBJECT_HEADER,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RawProviderConfig {
    pub adapter: String,
    #[serde(flatten)]
    pub extra: HashMap<String, toml::Value>,
}

#[derive(Clone)]
pub struct ProviderConfig {
    pub provider_id: String,
    pub adapter: IdentityProviderAdapter,
    pub extra: HashMap<String, toml::Value>,
    pub issuer: Option<HttpsUrl>,
    /// Upstream OIDC authorization endpoint; discovered from the issuer when
    /// absent. Required (configured or discovered) for
    /// `oauth21.upstream_provider` on exchange-serving roles.
    pub authorization_endpoint: Option<HttpsUrl>,
    pub jwks_uri: Option<HttpsUrl>,
    pub token_endpoint: Option<HttpsUrl>,
    pub revocation_endpoint: Option<HttpsUrl>,
}

/// Whether a provider setting holds a secret by its name: `client_secret`, and
/// any other key an adapter or an operator names as a secret, a password or an
/// inline private key. A `private_key_path` is a file name, not a secret.
pub fn is_secret_provider_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("secret") || key.contains("password") || key == "private_key"
}

/// A provider's own settings are an open table, so the secret ones are told
/// apart by name ([`is_secret_provider_key`]) and never printed; the keys are
/// sorted so the output does not change from run to run.
impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Extra<'a>(&'a HashMap<String, toml::Value>);
        impl std::fmt::Debug for Extra<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let mut keys: Vec<&String> = self.0.keys().collect();
                keys.sort();
                let mut map = f.debug_map();
                for key in keys {
                    if is_secret_provider_key(key) {
                        map.entry(key, &REDACTED);
                    } else {
                        map.entry(key, &self.0[key]);
                    }
                }
                map.finish()
            }
        }
        f.debug_struct("ProviderConfig")
            .field("provider_id", &self.provider_id)
            .field("adapter", &self.adapter)
            .field("extra", &Extra(&self.extra))
            .field("issuer", &self.issuer)
            .field("authorization_endpoint", &self.authorization_endpoint)
            .field("jwks_uri", &self.jwks_uri)
            .field("token_endpoint", &self.token_endpoint)
            .field("revocation_endpoint", &self.revocation_endpoint)
            .finish()
    }
}

impl ProviderConfig {
    fn resolve(provider_id: String, raw: RawProviderConfig) -> Result<Self, Error> {
        let endpoint = |name: &str| {
            raw.extra
                .get(name)
                .and_then(toml::Value::as_str)
                .map(|value| {
                    HttpsUrl::parse_field(
                        &format!("providers.{provider_id}.{name}"),
                        value.to_string(),
                    )
                })
                .transpose()
        };

        let issuer = endpoint("issuer")?;
        let authorization_endpoint = endpoint("authorization_endpoint")?;
        let jwks_uri = endpoint("jwks_uri")?;
        let token_endpoint = endpoint("token_endpoint")?;
        let revocation_endpoint = endpoint("revocation_endpoint")?;

        let adapter = IdentityProviderAdapter::parse_field(
            &format!("providers.{provider_id}.adapter"),
            raw.adapter,
        )?;

        // The issuer is required only for the generic OIDC adapter; the Apple
        // adapter pins its issuer to `https://appleid.apple.com` internally and
        // takes its settings from `extra`.
        if matches!(adapter, IdentityProviderAdapter::Oidc) && issuer.is_none() {
            return Err(Error::ConfigError {
                detail: format!("providers.{provider_id}.issuer: missing required HTTPS URL"),
            });
        }

        Ok(Self {
            provider_id,
            adapter,
            issuer,
            authorization_endpoint,
            jwks_uri,
            token_endpoint,
            revocation_endpoint,
            extra: raw.extra,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerRole {
    All,
    Exchange,
    Admin,
}
impl ServerRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Exchange => "exchange",
            Self::Admin => "admin",
        }
    }

    fn parse_field(field: &str, value: String) -> Result<Self, Error> {
        match value.as_str() {
            "all" => Ok(Self::All),
            "exchange" => Ok(Self::Exchange),
            "admin" => Ok(Self::Admin),
            _ => Err(Error::ConfigError {
                detail: format!("{field}: invalid server role {value:?}"),
            }),
        }
    }
}
impl AsRef<str> for ServerRole {
    fn as_ref(&self) -> &str {
        match self {
            Self::All => "all",
            Self::Exchange => "exchange",
            Self::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationMode {
    Open,
    ExistingUsersOnly,
}
impl RegistrationMode {
    /// Construct a validated registration mode outside config deserialization, for tests.
    pub fn parse(value: impl Into<String>) -> Result<Self, Error> {
        Self::parse_field("registration.mode", value.into())
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::ExistingUsersOnly => "existing_users_only",
        }
    }

    fn parse_field(field: &str, value: String) -> Result<Self, Error> {
        match value.as_str() {
            "open" => Ok(Self::Open),
            "existing_users_only" => Ok(Self::ExistingUsersOnly),
            _ => Err(Error::ConfigError {
                detail: format!("{field}: invalid registration mode {value:?}"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    EdDSA,
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    ES512,
}
impl SigningAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::PS256 => "PS256",
            Self::PS384 => "PS384",
            Self::PS512 => "PS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::ES512 => "ES512",
        }
    }

    fn parse_local_field(field: &str, value: String) -> Result<Self, Error> {
        match value.as_str() {
            "EdDSA" => Ok(Self::EdDSA),
            "ES384" => Ok(Self::ES384),
            _ => Err(Error::ConfigError {
                detail: format!(
                    "{field}: local keys require signing algorithm \"ES384\" (P-384) or \
                     \"EdDSA\" (Ed25519), got {value:?}"
                ),
            }),
        }
    }

    /// A verify-only key may carry any algorithm either adapter can sign with.
    fn parse_verification_field(field: &str, value: String) -> Result<Self, Error> {
        match value.as_str() {
            "EdDSA" => Ok(Self::EdDSA),
            _ => Self::parse_kms_field(field, value),
        }
    }

    /// Whether the algorithm signs over a 256-bit elliptic curve (Ed25519 or
    /// P-256), which the NSA's December 2026 advisory leaves off its recommended
    /// list.
    pub fn uses_256_bit_curve(&self) -> bool {
        match self {
            Self::EdDSA | Self::ES256 => true,
            Self::RS256
            | Self::RS384
            | Self::RS512
            | Self::PS256
            | Self::PS384
            | Self::PS512
            | Self::ES384
            | Self::ES512 => false,
        }
    }

    fn parse_kms_field(field: &str, value: String) -> Result<Self, Error> {
        match value.as_str() {
            "RS256" => Ok(Self::RS256),
            "RS384" => Ok(Self::RS384),
            "RS512" => Ok(Self::RS512),
            "PS256" => Ok(Self::PS256),
            "PS384" => Ok(Self::PS384),
            "PS512" => Ok(Self::PS512),
            "ES256" => Ok(Self::ES256),
            "ES384" => Ok(Self::ES384),
            "ES512" => Ok(Self::ES512),
            _ => Err(Error::ConfigError {
                detail: format!(
                    "{field}: invalid JWS signing algorithm {value:?}; expected RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, or ES512"
                ),
            }),
        }
    }
}

adapter_domain! {
    /// The closed domain for `audit.adapter`.
    pub enum AuditAdapter {
        Noop => "noop",
        Stdout => "stdout",
        Stderr => "stderr",
        /// `stdout` under a detected Lambda runtime, `stderr` elsewhere.
        Auto => "auto",
        Sqs => "sqs",
    }
}

adapter_domain! {
    /// The closed domain for `telemetry.exporter`.
    pub enum TelemetryExporter {
        None => "none",
        Otlp => "otlp",
        Stdout => "stdout",
        Xray => "xray",
        Prometheus => "prometheus",
    }
}

adapter_domain! {
    /// The closed domain for `key_manager.adapter`: the signing adapters the
    /// server can build.
    pub enum KeyManagerAdapter {
        Local => "local",
        Kms => "kms",
    }
}

adapter_domain! {
    /// The closed domain for `repository.adapter`: the stores that hold users
    /// (and, unless `session_repository.adapter` says otherwise, sessions).
    pub enum RepositoryAdapter {
        Dynamodb => "dynamodb",
        Postgres => "postgres",
        Sqlite => "sqlite",
    }
}

adapter_domain! {
    /// The closed domain for `session_repository.adapter`: the session-only
    /// stores, plus the `[repository]` stores, whose sections they then read.
    pub enum SessionRepositoryAdapter {
        Dynamodb => "dynamodb",
        Postgres => "postgres",
        Sqlite => "sqlite",
        Valkey => "valkey",
        Lmdb => "lmdb",
    }
}

impl From<RepositoryAdapter> for SessionRepositoryAdapter {
    /// Sessions fall back to the user store when `session_repository.adapter` is unset.
    fn from(adapter: RepositoryAdapter) -> Self {
        match adapter {
            RepositoryAdapter::Dynamodb => Self::Dynamodb,
            RepositoryAdapter::Postgres => Self::Postgres,
            RepositoryAdapter::Sqlite => Self::Sqlite,
        }
    }
}

adapter_domain! {
    /// The closed domain for `user_sync.adapter`.
    pub enum UserSyncAdapter {
        Webhook => "webhook",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InternalAuthMethod {
    SharedSecret,
    Oidc,
    OperatorToken,
    Mtls,
}
impl InternalAuthMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SharedSecret => "shared_secret",
            Self::Oidc => "oidc",
            Self::OperatorToken => "operator_token",
            Self::Mtls => "mtls",
        }
    }

    fn parse_field(field: &str, value: String) -> Result<Self, Error> {
        match value.as_str() {
            "shared_secret" => Ok(Self::SharedSecret),
            "oidc" => Ok(Self::Oidc),
            "operator_token" => Ok(Self::OperatorToken),
            "mtls" => Ok(Self::Mtls),
            _ => Err(Error::ConfigError {
                detail: format!("{field}: invalid internal auth method {value:?}"),
            }),
        }
    }
}

adapter_domain! {
    /// The closed domain for `providers.<name>.adapter`. Every adapter-selection
    /// field has its own domain (`key_manager`, `repository`,
    /// `session_repository`, `user_sync`, `audit` and this one), so a value
    /// that belongs to another field — `repository.adapter = "oidc"`, or
    /// `adapter = "postgres"` on a provider block — is rejected at config load,
    /// naming the field and what it accepts, rather than passing load and
    /// failing when the adapter is built.
    pub enum IdentityProviderAdapter {
        Oidc => "oidc",
        Apple => "apple",
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HttpsUrl(String);

/// Printed as an error would quote it ([`shown_url`]): a webhook or endpoint
/// URL can carry credentials before its host or a token in its query string.
impl std::fmt::Debug for HttpsUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HttpsUrl")
            .field(&format_args!("{}", shown_url(&self.0)))
            .finish()
    }
}
impl HttpsUrl {
    /// Construct a validated HTTPS URL outside config deserialization.
    pub fn parse(value: impl Into<String>) -> Result<Self, Error> {
        Self::parse_field("URL", value.into())
    }

    /// Construct an HTTP URL for test fixtures only.
    ///
    /// This API is an explicit fixture seam; production configuration and endpoint parsing use
    /// [`Self::parse`] exclusively.
    #[doc(hidden)]
    pub fn parse_for_test(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        let trimmed = value.trim();
        if trimmed.starts_with("http://") && trimmed.len() > "http://".len() {
            Ok(Self(trimmed.to_string()))
        } else {
            Self::parse(value)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn parse_field(field: &str, value: String) -> Result<Self, Error> {
        let trimmed = value.trim();
        if trimmed.starts_with("https://") && trimmed.len() > "https://".len() {
            Ok(Self(trimmed.to_string()))
        } else {
            Err(Error::ConfigError {
                detail: format!(
                    "{field}: expected non-empty HTTPS URL, got {}",
                    shown_url(&value)
                ),
            })
        }
    }
}
impl AsRef<str> for HttpsUrl {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsciiDomainPattern(String);
impl AsciiDomainPattern {
    /// Construct a validated domain pattern outside config deserialization, for tests.
    pub fn parse(value: impl Into<String>) -> Result<Self, Error> {
        Self::parse_field("domain pattern", value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn parse_field(field: &str, value: String) -> Result<Self, Error> {
        let trimmed = value.trim();
        let candidate = trimmed.strip_prefix("*.").unwrap_or(trimmed);
        if !trimmed.is_empty()
            && trimmed.is_ascii()
            && candidate.contains('.')
            && !trimmed.contains('/')
        {
            Ok(Self(trimmed.to_string()))
        } else {
            Err(Error::ConfigError {
                detail: format!("{field}: invalid allowlist entry {value:?}"),
            })
        }
    }
}
impl AsRef<str> for AsciiDomainPattern {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmptyString(String);
impl NonEmptyString {
    /// Construct a validated non-empty value outside config deserialization, for tests.
    pub fn parse(value: impl Into<String>) -> Result<Self, Error> {
        Self::parse_field("value", value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn parse_field(field: &str, value: String) -> Result<Self, Error> {
        if value.trim().is_empty() {
            Err(Error::ConfigError {
                detail: format!("{field}: must be non-empty"),
            })
        } else {
            Ok(Self(value))
        }
    }
    fn into_inner(self) -> String {
        self.0
    }
}
impl AsRef<str> for NonEmptyString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// [`parse_duration_field`] plus a strictly-positive requirement. Zero is
/// rejected because a zero-width window or interval can never do its job (a
/// zero grace window makes every lost response a reuse alarm; a zero cleanup
/// interval would spin); negatives cannot be expressed through the unsigned
/// parser, so only zero needs an explicit check.
fn parse_positive_duration_field(field: &str, value: &str) -> Result<std::time::Duration, Error> {
    let duration = parse_duration_field(field, value)?;
    if duration.as_secs() == 0 {
        return Err(Error::ConfigError {
            detail: format!("{field}: {value:?} must be greater than zero"),
        });
    }
    Ok(duration)
}

/// [`parse_positive_duration_field`] plus an inclusive upper bound in seconds.
/// The grace window is a deliberate weakening of rotation (a replaced
/// generation stays redeemable), so an unbounded value
/// is indistinguishable from no rotation and is rejected at load rather than
/// trusted.
fn parse_positive_duration_field_capped(
    field: &str,
    value: &str,
    max_secs: u64,
) -> Result<std::time::Duration, Error> {
    let duration = parse_positive_duration_field(field, value)?;
    if duration.as_secs() > max_secs {
        return Err(Error::ConfigError {
            detail: format!("{field}: {value:?} exceeds the maximum of {max_secs}s"),
        });
    }
    Ok(duration)
}

/// Upper bound, in seconds, on every configured duration: 1000 years of 365
/// days (`"365000d"`).
///
/// Deadlines are computed as `Timestamp::now() + ttl`, and a `jiff::Timestamp`
/// ends at year 9999 — adding past it panics. The ceiling sits roughly 7,000
/// years below that limit rather than at it, so a deadline stays representable
/// however late the clock reads and even when several configured durations are
/// summed into one instant. It is also far beyond any real credential lifetime,
/// so "effectively never expires" remains expressible. Timestamps past year
/// 9999 additionally lose the fixed-width text form the SQLite and DynamoDB
/// string comparisons rely on (`08-persistence.md` → Timestamp encoding).
pub const MAX_DURATION_SECS: u64 = 1000 * 365 * 24 * 60 * 60;

fn parse_duration_field(field: &str, value: &str) -> Result<std::time::Duration, Error> {
    let secs = crate::service::parse_duration_secs(value).map_err(|err| match err {
        Error::ConfigError { detail } => Error::ConfigError {
            detail: format!("{field}: {detail}"),
        },
        other => other,
    })?;
    if secs > MAX_DURATION_SECS {
        return Err(Error::ConfigError {
            detail: format!(
                "{field}: {value:?} exceeds the maximum of {MAX_DURATION_SECS}s (1000 years, \
                 \"365000d\"); longer durations cannot be represented as a timestamp"
            ),
        });
    }
    Ok(std::time::Duration::from_secs(secs))
}

pub const MAX_WEBHOOK_RETRIES: u32 = 10;
const DEFAULT_WEBHOOK_RETRIES: u32 = 2;

#[cfg(test)]
mod tests {
    use super::*;

    fn default_raw_config() -> RawConfig {
        toml::from_str(include_str!("../../../config/default.toml"))
            .expect("default config should deserialize")
    }

    fn assert_config_error(result: Result<Config, Error>, field: &str) {
        let Error::ConfigError { detail } = result.expect_err("config should be rejected") else {
            unreachable!("expected ConfigError");
        };
        assert!(
            detail.contains(field),
            "error {detail:?} should name {field:?}"
        );
    }

    #[test]
    fn https_url_parse_rejects_non_https_in_production_api() {
        let err = HttpsUrl::parse("http://provider.example/token")
            .expect_err("production URL constructor must reject HTTP");
        assert!(matches!(err, Error::ConfigError { .. }));
    }

    #[test]
    fn session_location_defaults_to_disabled() {
        let config = Config::resolve(default_raw_config()).expect("resolve");
        assert_eq!(config.session.location, SessionLocationConfig::default());
        assert!(!config.session.location.is_enabled());
    }

    #[test]
    fn session_location_headers_are_validated_and_lowercased() {
        let mut raw = default_raw_config();
        raw.session.location.city_header = "X-Viewer-City".into();
        raw.session.location.ip_header = "X-Viewer-Ip".into();
        let config = Config::resolve(raw).expect("resolve");
        assert_eq!(
            config.session.location.city_header.as_deref(),
            Some("x-viewer-city")
        );
        assert_eq!(config.session.location.region_header, None);
        assert!(config.session.location.is_enabled());
    }

    #[test]
    fn session_location_rejects_invalid_duplicate_and_orphan_trust() {
        let mut raw = default_raw_config();
        raw.session.location.city_header = "not a header".into();
        assert_config_error(Config::resolve(raw), "session.location.city_header");

        let mut raw = default_raw_config();
        raw.session.location.city_header = "X-Place".into();
        raw.session.location.region_header = "x-place".into();
        assert_config_error(Config::resolve(raw), "distinct");

        let mut raw = default_raw_config();
        raw.session.location.trust_headers_from_any_peer = true;
        assert_config_error(Config::resolve(raw), "trust_headers_from_any_peer");
    }

    #[test]
    fn resolve_default_toml() {
        let config = Config::resolve(default_raw_config()).expect("failed to resolve config");
        assert_eq!(config.server.host, "0.0.0.0");
        assert_eq!(config.server.port, 8080);
        assert_eq!(config.server.issuer.as_ref(), "https://auth.example.com");
        assert_eq!(config.server.request_timeout.as_secs(), 30);
        assert_eq!(config.registration.mode, RegistrationMode::Open);
        assert!(config.registration.domain_allowlist.is_none());
        assert_eq!(config.token.access_token_ttl.as_secs(), 15 * 60);
        assert_eq!(config.token.refresh_token_ttl.as_secs(), 30 * 24 * 60 * 60);
        assert_eq!(config.token.audience.as_ref(), "https://api.example.com");
        // Grants defaults: the direct ID-token grant ships disabled, with the documented
        // replay-protection durations, even though default.toml carries no `[grants]`.
        assert!(!config.grants.id_token);
        assert_eq!(config.grants.nonce_ttl.as_secs(), 10 * 60);
        assert_eq!(config.grants.max_assertion_lifetime.as_secs(), 60 * 60);
        assert!(config.providers.is_empty());
    }

    #[test]
    fn provider_endpoint_origins_survive_resolve_as_a_string_array_in_extra() {
        // The declared endpoint origins survive resolution as a string array in
        // `extra` (the typed lift and strict per-entry validation happen in the
        // server's `provider_config_to_oidc`).
        let mut raw = default_raw_config();
        let google: RawProviderConfig = toml::from_str(
            r#"
adapter = "oidc"
issuer = "https://accounts.google.com"
client_id = "google-client-id"
endpoint_origins = ["https://oauth2.googleapis.com", "https://www.googleapis.com"]
"#,
        )
        .expect("provider fixture deserializes");
        raw.providers.insert("google".to_string(), google);

        let config = Config::resolve(raw).expect("config with endpoint_origins resolves");
        let origins = config.providers["google"]
            .extra
            .get("endpoint_origins")
            .and_then(|v| v.as_array())
            .expect("endpoint_origins must parse as an array");
        assert_eq!(origins.len(), 2);
        assert_eq!(origins[0].as_str(), Some("https://oauth2.googleapis.com"));
        assert_eq!(origins[1].as_str(), Some("https://www.googleapis.com"));
    }

    #[test]
    fn resolve_accepts_representative_closed_config_values() {
        let cases = [
            ("server.role", "admin"),
            ("registration.mode", "existing_users_only"),
            ("key_manager.adapter", "local"),
            ("repository.adapter", "sqlite"),
            ("audit.adapter", "sqs"),
            ("telemetry.exporter", "otlp"),
        ];

        for (field, value) in cases {
            let mut raw = default_raw_config();
            match field {
                "server.role" => raw.server.role = value.into(),
                "registration.mode" => raw.registration.mode = value.into(),
                "key_manager.adapter" => raw.key_manager.adapter = Some(value.into()),
                "repository.adapter" => raw.repository.adapter = Some(value.into()),
                "audit.adapter" => raw.audit.adapter = value.into(),
                "telemetry.exporter" => raw.telemetry.exporter = value.into(),
                _ => unreachable!("test case field is known"),
            }
            Config::resolve(raw)
                .unwrap_or_else(|err| panic!("{field}={value:?} should resolve: {err}"));
        }
    }

    #[test]
    fn resolve_rejects_non_jws_and_wrong_adapter_signing_algorithms_at_load() {
        let cases = [
            ("key_manager.kms.algorithm", "ECDSA_SHA_256"),
            ("key_manager.kms.algorithm", "ECDSA_SHA256"),
            ("key_manager.kms.algorithm", "EdDSA"),
            ("key_manager.local.algorithm", "ES256"),
            ("key_manager.local.algorithm", "RS256"),
        ];

        for (field, value) in cases {
            let mut raw = default_raw_config();
            if field == "key_manager.kms.algorithm" {
                raw.key_manager.kms = Some(RawKmsConfig {
                    key_id: "key-id".into(),
                    algorithm: value.into(),
                    kid: "kid".into(),
                });
            } else {
                raw.key_manager.local = Some(RawLocalKeyConfig {
                    private_key_path: "key.pem".into(),
                    algorithm: value.into(),
                    kid: "kid".into(),
                });
            }
            assert_config_error(Config::resolve(raw), field);
        }
    }

    /// `(label, kid, algorithm)` of one `[key_manager.verification_keys.<label>]`.
    type VerificationKeyCase<'a> = (&'a str, &'a str, &'a str);

    /// A raw config whose local signing key is `signing`/ES384, with `keys` published
    /// beside it.
    fn raw_with_verification_keys(keys: &[VerificationKeyCase]) -> RawConfig {
        let mut raw = default_raw_config();
        raw.key_manager.adapter = Some("local".into());
        raw.key_manager.local = Some(RawLocalKeyConfig {
            private_key_path: "key.pem".into(),
            algorithm: "ES384".into(),
            kid: "signing".into(),
        });
        for (label, kid, algorithm) in keys {
            raw.key_manager.verification_keys.insert(
                (*label).into(),
                RawVerificationKeyConfig {
                    kid: (*kid).into(),
                    algorithm: (*algorithm).into(),
                    public_key_path: "key.pub.pem".into(),
                },
            );
        }
        raw
    }

    #[test]
    fn verification_keys_resolve_with_any_signable_algorithm() {
        let raw = raw_with_verification_keys(&[("a", "old", "EdDSA"), ("b", "next", "PS256")]);
        let keys = Config::resolve(raw).expect("resolves").key_manager;
        assert_eq!(
            keys.signing_key(),
            Some(("signing", SigningAlgorithm::ES384))
        );
        let algorithms: Vec<_> = keys.verification_keys.iter().map(|k| k.algorithm).collect();
        assert_eq!(
            algorithms,
            [SigningAlgorithm::EdDSA, SigningAlgorithm::PS256]
        );
    }

    #[test]
    fn verification_keys_reject_reused_kids_bad_values_and_too_many() {
        let cases: [(&[VerificationKeyCase], &str); 4] = [
            (&[("a", "signing", "EdDSA")], "\"signing\""),
            (
                &[("a", "old", "EdDSA"), ("b", "old", "ES384")],
                "already used",
            ),
            (&[("a", "old", "HS256")], "verification_keys.a.algorithm"),
            (&[("a", "", "EdDSA")], "verification_keys.a.kid"),
        ];
        for (keys, expected) in cases {
            assert_config_error(Config::resolve(raw_with_verification_keys(keys)), expected);
        }

        let labels: Vec<String> = (0..=MAX_VERIFICATION_KEYS)
            .map(|i| format!("k{i}"))
            .collect();
        let keys: Vec<_> = labels
            .iter()
            .map(|l| (l.as_str(), l.as_str(), "ES384"))
            .collect();
        assert!(Config::resolve(raw_with_verification_keys(&keys[1..])).is_ok());
        assert_config_error(
            Config::resolve(raw_with_verification_keys(&keys)),
            "at most 8",
        );
    }

    #[test]
    fn resolve_accepts_all_kms_jws_algorithms() {
        for algorithm in [
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
        ] {
            let mut raw = default_raw_config();
            raw.key_manager.kms = Some(RawKmsConfig {
                key_id: "key-id".into(),
                algorithm: algorithm.into(),
                kid: "kid".into(),
            });
            let config = Config::resolve(raw)
                .unwrap_or_else(|err| panic!("KMS algorithm {algorithm} should resolve: {err}"));
            assert_eq!(
                config
                    .key_manager
                    .kms
                    .expect("KMS config present")
                    .algorithm
                    .as_str(),
                algorithm
            );
        }
    }

    #[test]
    fn resolve_rejects_invalid_closed_config_values_with_field_names() {
        let cases = [
            ("server.role", "unknown"),
            ("registration.mode", "existing_users"),
            ("key_manager.adapter", ""),
            ("repository.adapter", ""),
            ("audit.adapter", "syslog"),
            ("telemetry.exporter", "zipkin"),
        ];

        for (field, value) in cases {
            let mut raw = default_raw_config();
            match field {
                "server.role" => raw.server.role = value.into(),
                "registration.mode" => raw.registration.mode = value.into(),
                "key_manager.adapter" => raw.key_manager.adapter = Some(value.into()),
                "repository.adapter" => raw.repository.adapter = Some(value.into()),
                "audit.adapter" => raw.audit.adapter = value.into(),
                "telemetry.exporter" => raw.telemetry.exporter = value.into(),
                _ => unreachable!("test case field is known"),
            }
            assert_config_error(Config::resolve(raw), field);
        }
    }

    /// The committed default selects no store and no signing adapter. It used to
    /// carry `adapter = "oidc"` for both as a placeholder, which passed load and
    /// surfaced at startup as `unknown repository adapter: oidc`.
    #[test]
    fn the_committed_default_selects_no_store_and_no_key_manager() {
        let config = Config::test_default();
        assert_eq!(config.repository.adapter, None);
        assert_eq!(config.key_manager.adapter, None);
        assert_eq!(config.session_repository.adapter, None);
        assert_eq!(config.user_sync.adapter, None);
    }

    /// Every adapter-selection field rejects a value from outside its own domain
    /// at load, naming the field, the value received and every accepted value.
    #[test]
    fn adapter_selection_errors_name_the_field_the_value_and_the_choices() {
        type Set = fn(&mut RawConfig, String);
        let cases: [(&str, &str, String, Set); 8] = [
            (
                "repository.adapter",
                "oidc",
                RepositoryAdapter::accepted(),
                |raw, v| raw.repository.adapter = Some(v),
            ),
            (
                "key_manager.adapter",
                "oidc",
                KeyManagerAdapter::accepted(),
                |raw, v| raw.key_manager.adapter = Some(v),
            ),
            (
                "session_repository.adapter",
                "webhook",
                SessionRepositoryAdapter::accepted(),
                |raw, v| raw.session_repository.adapter = Some(v),
            ),
            (
                "user_sync.adapter",
                "noop",
                UserSyncAdapter::accepted(),
                |raw, v| raw.user_sync.adapter = Some(v),
            ),
            (
                "audit.adapter",
                "syslog",
                AuditAdapter::accepted(),
                |raw, v| raw.audit.adapter = v,
            ),
            (
                "rate_limit.store",
                "valkey",
                RateLimitStore::accepted(),
                |raw, v| raw.rate_limit.store = v,
            ),
            (
                "telemetry.exporter",
                "zipkin",
                TelemetryExporter::accepted(),
                |raw, v| raw.telemetry.exporter = v,
            ),
            (
                "providers.myidp.adapter",
                "postgres",
                IdentityProviderAdapter::accepted(),
                |raw, v| {
                    raw.providers.insert(
                        "myidp".to_string(),
                        toml::from_str(&format!(
                            "adapter = {v:?}\nissuer = \"https://idp.example.com\""
                        ))
                        .expect("provider fixture deserializes"),
                    );
                },
            ),
        ];

        for (field, value, accepted, set) in cases {
            let mut raw = default_raw_config();
            set(&mut raw, value.to_string());
            let Error::ConfigError { detail } =
                Config::resolve(raw).expect_err("a value from another domain is rejected")
            else {
                unreachable!("expected ConfigError");
            };
            for expected in [field, &format!("{value:?}"), &accepted] {
                assert!(
                    detail.contains(expected),
                    "{field}: expected {expected:?} in {detail:?}"
                );
            }
        }
    }

    /// The accepted lists are the domains the server builds, and each listed
    /// value parses back to itself.
    #[test]
    fn adapter_domains_list_exactly_what_they_accept() {
        assert_eq!(
            RepositoryAdapter::accepted(),
            r#""dynamodb", "postgres", "sqlite""#
        );
        assert_eq!(KeyManagerAdapter::accepted(), r#""local", "kms""#);
        assert_eq!(
            SessionRepositoryAdapter::accepted(),
            r#""dynamodb", "postgres", "sqlite", "valkey", "lmdb""#
        );
        assert_eq!(UserSyncAdapter::accepted(), r#""webhook""#);
        for adapter in RepositoryAdapter::ALL {
            assert_eq!(
                RepositoryAdapter::parse_field("repository.adapter", adapter.as_str().into())
                    .expect("a listed value parses"),
                *adapter
            );
            // Every store a user repository can use can also hold sessions.
            assert_eq!(
                SessionRepositoryAdapter::from(*adapter).as_str(),
                adapter.as_str()
            );
        }
    }

    /// A value that does not look like an adapter name (a URL expanded into the
    /// wrong key, say) is described by length, never repeated.
    #[test]
    fn adapter_selection_errors_do_not_repeat_values_that_are_not_names() {
        let mut raw = default_raw_config();
        raw.repository.adapter = Some("postgres://app:hunter2@db.internal/app".into());
        let Error::ConfigError { detail } = Config::resolve(raw).expect_err("a URL is not a store")
        else {
            unreachable!("expected ConfigError");
        };
        assert!(!detail.contains("hunter2"), "value leaked: {detail}");
        assert!(detail.contains("38-byte value (not shown)"), "{detail}");
    }

    /// `[grants]` deserializes to its explicit values when present; every key is
    /// optional, so an operator can override just one duration.
    #[test]
    fn grants_section_resolves_explicit_values() {
        let parsed: RawConfig = toml::from_str(
            r#"
[grants]
id_token = true
nonce_ttl = "5m"
max_assertion_lifetime = "30m"
"#,
        )
        .expect("explicit [grants] must deserialize");
        let mut raw = default_raw_config();
        raw.grants = parsed.grants;
        let explicit = Config::resolve(raw).expect("explicit [grants] must resolve");

        assert!(explicit.grants.id_token);
        assert_eq!(explicit.grants.nonce_ttl.as_secs(), 5 * 60);
        assert_eq!(explicit.grants.max_assertion_lifetime.as_secs(), 30 * 60);
    }

    /// Omitting `[grants]` entirely must land on the safe compiled defaults: direct
    /// ID-token service off, and the documented `10m` / `1h` durations.
    #[test]
    fn omitted_grants_section_uses_disabled_direct_grant_defaults() {
        let config = Config::resolve(default_raw_config()).expect("default config resolves");

        assert!(
            !config.grants.id_token,
            "the direct ID-token grant must default to disabled"
        );
        assert_eq!(config.grants.nonce_ttl.as_secs(), 10 * 60);
        assert_eq!(config.grants.max_assertion_lifetime.as_secs(), 60 * 60);

        // Negative-space on deserialization: an empty TOML document (no sections at all)
        // must still parse — serde defaults everywhere, per 06-configuration.md.
        let empty: RawConfig =
            toml::from_str("").expect("an empty config document must deserialize");
        assert!(!empty.grants.id_token);
    }

    /// An unparseable `grants.nonce_ttl` must fail resolution naming the exact field,
    /// not be absorbed until some later request reads it.
    #[test]
    fn resolve_rejects_unparseable_nonce_ttl() {
        let mut raw = default_raw_config();
        raw.grants.nonce_ttl = "not-a-duration".to_string();

        let err = Config::resolve(raw).expect_err("bad nonce_ttl must be rejected");

        match err {
            Error::ConfigError { detail } => {
                assert!(
                    detail.contains("grants.nonce_ttl"),
                    "detail must name the field: {detail}"
                );
                assert!(
                    detail.contains("not-a-duration"),
                    "detail must echo the bad value: {detail}"
                );
            }
            other => panic!("expected ConfigError, got {other:?}"),
        }
    }

    /// An unparseable `grants.max_assertion_lifetime` fails resolution the same way:
    /// precise field name, echoed bad value.
    #[test]
    fn resolve_rejects_unparseable_max_assertion_lifetime() {
        let mut raw = default_raw_config();
        raw.grants.max_assertion_lifetime = "forever".to_string();

        let err = Config::resolve(raw).expect_err("bad max_assertion_lifetime must be rejected");

        match err {
            Error::ConfigError { detail } => {
                assert!(
                    detail.contains("grants.max_assertion_lifetime"),
                    "detail must name the field: {detail}"
                );
                assert!(
                    detail.contains("forever"),
                    "detail must echo the bad value: {detail}"
                );
            }
            other => panic!("expected ConfigError, got {other:?}"),
        }
    }

    /// Positive-space boundary: valid custom durations (including a zero-length nonce
    /// TTL) pass resolution, and an enabled switch resolves too — only *unparseable*
    /// durations fail closed.
    #[test]
    fn resolve_accepts_valid_grant_durations_and_enabled_switch() {
        let mut enabled = default_raw_config();
        enabled.grants.id_token = true;
        enabled.grants.nonce_ttl = "90s".to_string();
        enabled.grants.max_assertion_lifetime = "2h".to_string();
        let resolved = Config::resolve(enabled)
            .expect("valid custom durations with the grant enabled must pass");
        assert!(resolved.grants.id_token);
        assert_eq!(resolved.grants.nonce_ttl.as_secs(), 90);

        // At-the-boundary value: "0s" parses fine as a duration (a zero-length claim
        // window is operationally useless but not malformed), so resolution accepts it;
        // policy enforcement belongs above the config layer.
        let mut zero_ttl = default_raw_config();
        zero_ttl.grants.nonce_ttl = "0s".to_string();
        assert!(
            Config::resolve(zero_ttl).is_ok(),
            "a parseable zero duration must not fail config load"
        );
    }
}

#[cfg(test)]
mod admin_plane_config_tests {
    use super::*;

    /// 32 bytes exactly: the documented shared-secret floor.
    const TEST_SHARED_SECRET: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn test_shared_secret_constant_meets_the_documented_floor() {
        assert_eq!(TEST_SHARED_SECRET.len(), MIN_SHARED_SECRET_BYTES);
    }

    fn default_raw_config() -> RawConfig {
        toml::from_str(include_str!("../../../config/default.toml"))
            .expect("default config should deserialize")
    }

    /// A raw config that serves the internal API under the given role and
    /// mechanisms, with the given shared secret (when provided).
    fn served_raw(role: &str, auth_methods: &[&str], shared_secret: Option<&str>) -> RawConfig {
        let mut raw = default_raw_config();
        raw.server.role = role.to_string();
        raw.internal_api.enabled = true;
        raw.internal_api.auth_methods = auth_methods.iter().map(|s| s.to_string()).collect();
        raw.internal_api.shared_secret = shared_secret.map(str::to_string);
        raw
    }

    fn assert_rejected(raw: RawConfig, fragment: &str) {
        let Error::ConfigError { detail } =
            Config::resolve(raw).expect_err("config should be rejected")
        else {
            unreachable!("expected ConfigError");
        };
        assert!(
            detail.contains(fragment),
            "error {detail:?} should mention {fragment:?}"
        );
    }

    // ── exchange-only default (task 02) ─────────────────────────────────

    #[test]
    fn server_role_absent_resolves_to_exchange_default() {
        let mut raw = default_raw_config();
        raw.server.role = String::new();
        let config = Config::resolve(raw).expect("absent role resolves");
        assert_eq!(config.server.role, ServerRole::Exchange);
    }

    #[test]
    fn explicit_all_and_admin_roles_are_preserved() {
        for (value, expected) in [("all", ServerRole::All), ("admin", ServerRole::Admin)] {
            let mut raw = default_raw_config();
            raw.server.role = value.to_string();
            let config = Config::resolve(raw).expect("explicit role resolves");
            assert_eq!(config.server.role, expected);
        }
    }

    #[test]
    fn default_role_with_enabled_internal_api_is_not_served() {
        // The exchange-only default never binds the admin plane, so enabling
        // the flag alone must not trigger the served-plane validation (no
        // mechanisms and no secret are configured here).
        let mut raw = default_raw_config();
        raw.server.role = String::new();
        raw.internal_api.enabled = true;
        let config = Config::resolve(raw).expect("unserved internal API resolves");
        assert_eq!(config.server.role, ServerRole::Exchange);
        assert!(config.internal_api.enabled);
    }

    // ── mechanism list (task 03) ────────────────────────────────────────

    #[test]
    fn served_internal_api_with_no_mechanisms_is_rejected() {
        assert_rejected(
            served_raw("admin", &[], Some(TEST_SHARED_SECRET)),
            "internal_api.auth_methods must be non-empty",
        );
    }

    #[test]
    fn unknown_auth_mechanism_names_are_rejected() {
        assert_rejected(
            served_raw("admin", &["bogus"], Some(TEST_SHARED_SECRET)),
            "internal_api.auth_methods",
        );
    }

    #[test]
    fn duplicate_auth_mechanisms_are_rejected() {
        assert_rejected(
            served_raw(
                "admin",
                &["shared_secret", "shared_secret"],
                Some(TEST_SHARED_SECRET),
            ),
            "more than once",
        );
    }

    #[test]
    fn singular_auth_method_alias_reads_as_one_element_list() {
        let raw: RawInternalApiConfig = toml::from_str(
            r#"
enabled = true
auth_method = "shared_secret"
"#,
        )
        .expect("singular alias deserializes");
        assert_eq!(raw.auth_methods, vec!["shared_secret".to_string()]);
    }

    // ── shared-secret floor (task 03) ───────────────────────────────────

    #[test]
    fn shared_secret_length_floor_boundary_is_enforced() {
        // 31 bytes: one below the floor — rejected, naming only the length.
        let below = "a".repeat(MIN_SHARED_SECRET_BYTES - 1);
        let Error::ConfigError { detail } =
            Config::resolve(served_raw("admin", &["shared_secret"], Some(&below)))
                .expect_err("a 31-byte secret must be rejected")
        else {
            unreachable!("expected ConfigError");
        };
        assert!(
            detail.contains("at least 32"),
            "must name the floor: {detail}"
        );
        assert!(
            !detail.contains(&below),
            "the secret value must never appear in the error"
        );

        // 32 bytes: exactly the floor — accepted.
        let config = Config::resolve(served_raw(
            "admin",
            &["shared_secret"],
            Some(TEST_SHARED_SECRET),
        ))
        .expect("a 32-byte secret must be accepted");
        assert!(config.internal_api.uses_shared_secret());
    }

    #[test]
    fn served_internal_api_with_missing_secret_is_rejected() {
        assert_rejected(
            served_raw("admin", &["shared_secret"], None),
            "internal_api.shared_secret",
        );
    }

    // ── listener collision (task 04) ────────────────────────────────────

    #[test]
    fn internal_api_listener_defaults_to_loopback_adjacent_port() {
        let config = Config::resolve(served_raw(
            "admin",
            &["shared_secret"],
            Some(TEST_SHARED_SECRET),
        ))
        .expect("served admin config resolves");
        assert_eq!(config.internal_api.host, DEFAULT_INTERNAL_API_HOST);
        assert_eq!(config.internal_api.port, DEFAULT_INTERNAL_API_PORT);
        assert_eq!(
            config.internal_api.bind_address(),
            format!("{DEFAULT_INTERNAL_API_HOST}:{DEFAULT_INTERNAL_API_PORT}")
        );
    }

    #[test]
    fn listeners_collide_matches_exact_and_wildcard_pairs_only() {
        assert!(listeners_collide("0.0.0.0", 8080, "0.0.0.0", 8080));
        assert!(listeners_collide("127.0.0.1", 8080, "127.0.0.1", 8080));
        assert!(
            listeners_collide("0.0.0.0", 8080, "127.0.0.1", 8080),
            "a wildcard covers every specific interface on the same port"
        );
        assert!(listeners_collide("::", 9000, "127.0.0.1", 9000));
        assert!(!listeners_collide("0.0.0.0", 8080, "0.0.0.0", 8081));
        assert!(!listeners_collide("127.0.0.1", 8080, "127.0.0.2", 8080));
    }

    #[test]
    fn all_role_with_colliding_admin_listener_is_rejected() {
        let mut raw = served_raw("all", &["shared_secret"], Some(TEST_SHARED_SECRET));
        raw.internal_api.host = raw.server.host.clone();
        raw.internal_api.port = raw.server.port;
        assert_rejected(raw, "collides with the public listener");
    }

    #[test]
    fn admin_role_on_the_public_port_is_accepted() {
        // role = "admin" never binds the public socket, so equal values are
        // harmless.
        let mut raw = served_raw("admin", &["shared_secret"], Some(TEST_SHARED_SECRET));
        raw.internal_api.host = raw.server.host.clone();
        raw.internal_api.port = raw.server.port;
        Config::resolve(raw).expect("admin role on the public port resolves");
    }

    #[test]
    fn all_role_with_distinct_listeners_is_accepted() {
        let raw = served_raw("all", &["shared_secret"], Some(TEST_SHARED_SECRET));
        Config::resolve(raw).expect("distinct listeners resolve");
    }

    #[test]
    fn admin_listener_collision_is_ignored_when_internal_api_disabled() {
        let mut raw = default_raw_config();
        raw.server.role = "all".to_string();
        raw.internal_api.enabled = false;
        raw.internal_api.host = raw.server.host.clone();
        raw.internal_api.port = raw.server.port;
        Config::resolve(raw).expect("a disabled admin listener cannot collide");
    }

    // ── operator-token mechanism requirements ───────────────────────────

    fn operator_token_raw() -> RawConfig {
        let mut raw = served_raw("admin", &["operator_token"], None);
        raw.key_manager.adapter = Some("local".to_string());
        raw.key_manager.local = Some(RawLocalKeyConfig {
            private_key_path: "/tmp/test-key.pem".to_string(),
            algorithm: "EdDSA".to_string(),
            kid: "test-kid".to_string(),
        });
        raw
    }

    #[test]
    fn operator_token_on_a_keyless_manager_is_rejected() {
        let mut raw = operator_token_raw();
        raw.key_manager.adapter = None;
        raw.key_manager.local = None;
        assert_rejected(raw, "key_manager.adapter");
    }

    #[test]
    fn operator_token_with_a_real_key_manager_is_accepted() {
        let config = Config::resolve(operator_token_raw())
            .expect("operator_token over a local key manager resolves");
        assert!(config.internal_api.uses_operator_token());
        assert_eq!(config.internal_api.token_audience, DEFAULT_TOKEN_AUDIENCE);
        assert_eq!(config.internal_api.required_claim, DEFAULT_REQUIRED_CLAIM);
        assert_eq!(config.internal_api.required_value, DEFAULT_REQUIRED_VALUE);
    }

    #[test]
    fn blank_required_value_is_rejected_while_operator_token_enabled() {
        let mut raw = operator_token_raw();
        raw.internal_api.required_value = "   ".to_string();
        assert_rejected(raw, "internal_api.required_value");
    }

    #[test]
    fn operator_token_audience_shared_with_user_tokens_is_rejected() {
        let mut raw = operator_token_raw();
        raw.internal_api.token_audience = raw.token.audience.clone();
        assert_rejected(raw, "must differ from");
    }

    #[test]
    fn audience_equality_is_only_refused_while_operator_token_is_enabled() {
        let mut raw = served_raw("admin", &["shared_secret"], Some(TEST_SHARED_SECRET));
        raw.internal_api.token_audience = raw.token.audience.clone();
        Config::resolve(raw)
            .expect("a shared audience is harmless while operator_token is disabled");
    }

    // ── [oauth21.resources.<name>] ───────────────────────────────────────

    fn with_resource(mut raw: RawConfig, name: &str, uri: &str) -> RawConfig {
        raw.oauth21.resources.insert(
            name.to_string(),
            RawResourceProfileConfig {
                uri: uri.to_string(),
                access_token_ttl: None,
                refresh_token_ttl: None,
                scopes: vec!["mcp:read".to_string(), "mcp:write".to_string()],
            },
        );
        raw
    }

    #[test]
    fn oauth21_resources_default_to_empty() {
        let config = Config::resolve(default_raw_config()).expect("default resolves");
        assert!(config.oauth21.resources.is_empty());
    }

    // ── MAX_DURATION_SECS ────────────────────────────────────────────────

    /// The ceiling is 1000 years, and `now + ceiling` (even several times
    /// over) stays inside `jiff::Timestamp`'s range — the property that makes
    /// deadline arithmetic panic-free.
    #[test]
    fn max_duration_leaves_headroom_below_the_timestamp_limit() {
        use crate::time::{SignedDuration, Timestamp};

        assert_eq!(MAX_DURATION_SECS, 31_536_000_000);
        assert_eq!(MAX_DURATION_SECS, 365_000 * 24 * 60 * 60);
        let ceiling = SignedDuration::from_secs(MAX_DURATION_SECS as i64);
        let mut deadline = Timestamp::now();
        for _ in 0..4 {
            deadline = deadline
                .checked_add(ceiling)
                .expect("four ceilings past now must still be representable");
        }
        assert!(deadline < Timestamp::MAX);
    }

    #[test]
    fn durations_at_the_ceiling_are_accepted() {
        let mut raw = with_resource(default_raw_config(), "mcp", "https://mcp.example.com");
        raw.token.refresh_token_ttl = "365000d".to_string();
        raw.token.refresh_reuse_retention = "365000d".to_string();
        raw.grants.nonce_ttl = "365000d".to_string();
        raw.oauth21
            .resources
            .get_mut("mcp")
            .expect("profile")
            .refresh_token_ttl = Some("365000d".to_string());
        let config = Config::resolve(raw).expect("the ceiling itself is valid");
        assert_eq!(config.token.refresh_token_ttl.as_secs(), MAX_DURATION_SECS);
        assert_eq!(
            config.token.refresh_reuse_retention_secs(),
            MAX_DURATION_SECS
        );
        assert_eq!(config.grants.nonce_ttl.as_secs(), MAX_DURATION_SECS);
    }

    /// `"9999999d"` (about 27,000 years) resolved before the ceiling existed
    /// and then panicked on the first `Timestamp::now() + ttl`.
    #[test]
    fn durations_past_the_ceiling_are_rejected_naming_the_field() {
        for too_long in ["365001d", "9999999d", "31536000001s"] {
            let mut raw = default_raw_config();
            raw.token.refresh_token_ttl = too_long.to_string();
            assert_rejected(raw, "token.refresh_token_ttl");

            let mut raw = default_raw_config();
            raw.token.refresh_reuse_retention = too_long.to_string();
            assert_rejected(raw, "token.refresh_reuse_retention");

            let mut raw = default_raw_config();
            raw.grants.nonce_ttl = too_long.to_string();
            assert_rejected(raw, "grants.nonce_ttl");

            let mut raw = with_resource(default_raw_config(), "mcp", "https://mcp.example.com");
            raw.oauth21
                .resources
                .get_mut("mcp")
                .expect("profile")
                .refresh_token_ttl = Some(too_long.to_string());
            assert_rejected(raw, "refresh_token_ttl");
        }

        let mut raw = default_raw_config();
        raw.token.refresh_token_ttl = "9999999d".to_string();
        assert_rejected(raw, "exceeds the maximum of 31536000000s (1000 years");
    }

    #[test]
    fn resource_profile_resolves_with_ttl_fallbacks_and_lookup() {
        let mut raw = with_resource(default_raw_config(), "mcp", "https://mcp.example.com");
        raw.oauth21
            .resources
            .get_mut("mcp")
            .expect("profile")
            .access_token_ttl = Some("5m".to_string());
        let config = Config::resolve(raw).expect("profile resolves");
        let (name, resource) = config
            .oauth21
            .find_resource_by_uri("https://mcp.example.com")
            .expect("found");
        assert_eq!(name, "mcp");
        assert_eq!(
            resource.effective_access_token_ttl(&config.token).as_secs(),
            300
        );
        assert_eq!(
            resource.effective_refresh_token_ttl(&config.token),
            config.token.refresh_token_ttl
        );
        assert_eq!(resource.scopes, vec!["mcp:read", "mcp:write"]);
        assert!(config
            .oauth21
            .find_resource_by_uri("https://mcp.example.com/")
            .is_none());
    }

    #[test]
    fn canonical_resource_uris_are_accepted_verbatim() {
        for uri in [
            "https://mcp.example.com",
            "https://mcp.example.com/",
            "https://mcp.example.com/v1/mcp",
            "https://mcp.example.com:8443/mcp",
            "https://xn--bcher-kva.example/",
            "https://[::1]:8443/x",
            "https://10.0.0.1/a/.well-known/b",
        ] {
            let parsed = CanonicalResourceUri::parse_field("f", uri)
                .unwrap_or_else(|e| panic!("{uri} should be canonical: {e}"));
            assert_eq!(parsed.as_str(), uri, "stored verbatim");
        }
    }

    #[test]
    fn non_canonical_resource_uris_are_rejected() {
        let long = format!("https://mcp.example.com/{}", "a".repeat(2048));
        for uri in [
            "",
            "http://mcp.example.com",
            "HTTPS://mcp.example.com",
            "https://MCP.example.com",
            "https://mcp.example.com:443",
            "https://mcp.example.com:0443/",
            "https://mcp.example.com:99999",
            "https://mcp.example.com:",
            "https://mcp.example.com/?q=1",
            "https://mcp.example.com/#f",
            "https://user@mcp.example.com",
            "https://user:pw@mcp.example.com",
            "https://mcp.example.com/a/../b",
            "https://mcp.example.com/./b",
            "https://mcp.example.com/a/%2e%2e/b",
            "https://bücher.example/",
            "https://mcp.example.com./",
            "https:///path",
            "https://mcp.example.com/a b",
            "https://mcp.example.com\\a",
            long.as_str(),
        ] {
            assert!(
                CanonicalResourceUri::parse_field("oauth21.resources.mcp.uri", uri).is_err(),
                "{uri:?} must be rejected"
            );
        }
    }

    #[test]
    fn resource_names_are_closed() {
        for bad in ["", "has space", "dot.name", &"a".repeat(65)] {
            let raw = with_resource(default_raw_config(), bad, "https://mcp.example.com");
            assert_rejected(raw, "oauth21.resources key");
        }
        let raw = with_resource(
            default_raw_config(),
            "mcp_server-1",
            "https://mcp.example.com",
        );
        Config::resolve(raw).expect("valid name");
    }

    #[test]
    fn resource_scopes_and_ttls_are_validated() {
        let mut raw = with_resource(default_raw_config(), "mcp", "https://mcp.example.com");
        raw.oauth21.resources.get_mut("mcp").expect("p").scopes =
            vec!["a".to_string(), "a".to_string()];
        assert_rejected(raw, "duplicate scope");

        let mut raw = with_resource(default_raw_config(), "mcp", "https://mcp.example.com");
        raw.oauth21.resources.get_mut("mcp").expect("p").scopes = vec!["has space".to_string()];
        assert_rejected(raw, "oauth21.resources.mcp.scopes");

        let mut raw = with_resource(default_raw_config(), "mcp", "https://mcp.example.com");
        raw.oauth21.resources.get_mut("mcp").expect("p").scopes =
            (0..65).map(|i| format!("s{i}")).collect();
        assert_rejected(raw, "oauth21.resources.mcp.scopes");

        let mut raw = with_resource(default_raw_config(), "mcp", "https://mcp.example.com");
        raw.oauth21
            .resources
            .get_mut("mcp")
            .expect("p")
            .refresh_token_ttl = Some("0s".to_string());
        assert_rejected(raw, "oauth21.resources.mcp.refresh_token_ttl");
    }

    #[test]
    fn resource_audiences_must_be_unique_and_distinct_from_token_audience() {
        let raw = with_resource(default_raw_config(), "a", "https://mcp.example.com");
        let raw = with_resource(raw, "b", "https://mcp.example.com");
        assert_rejected(raw, "duplicates");

        let audience = default_raw_config().token.audience;
        if audience.starts_with("https://") {
            let raw = with_resource(default_raw_config(), "a", &audience);
            assert_rejected(raw, "must differ from token.audience");
        }
        let mut raw = with_resource(default_raw_config(), "a", "https://mcp.example.com");
        raw.token.audience = "https://mcp.example.com".to_string();
        assert_rejected(raw, "must differ from token.audience");
    }

    #[test]
    fn resource_audience_must_differ_from_operator_token_audience_when_served() {
        let raw = operator_token_raw();
        let operator_audience = raw.internal_api.token_audience.clone();
        if CanonicalResourceUri::parse_field("f", &operator_audience).is_ok() {
            let raw = with_resource(raw, "a", &operator_audience);
            assert_rejected(raw, "internal_api.token_audience");
        }
        let mut raw = with_resource(operator_token_raw(), "a", "https://ops.example.com");
        raw.internal_api.token_audience = "https://ops.example.com".to_string();
        assert_rejected(raw, "internal_api.token_audience");

        let mut raw = with_resource(
            served_raw("admin", &["shared_secret"], Some(TEST_SHARED_SECRET)),
            "a",
            "https://ops.example.com",
        );
        raw.internal_api.token_audience = "https://ops.example.com".to_string();
        Config::resolve(raw).expect("harmless while operator_token is disabled");
    }

    // ── mtls mechanism requirements ─────────────────────────────────────

    #[test]
    fn empty_mtls_subject_header_is_rejected_while_mtls_enabled() {
        let mut raw = served_raw("admin", &["mtls"], None);
        raw.internal_api.mtls = Some(MtlsConfig {
            subject_header: "  ".to_string(),
        });
        assert_rejected(raw, "internal_api.mtls.subject_header");
    }

    // ── reserved custom claims ──────────────────────────────────────────

    #[test]
    fn reserved_name_in_token_custom_claims_is_rejected() {
        let mut raw = default_raw_config();
        raw.token.custom_claims = Some(HashMap::from([("sid".to_string(), "forged".to_string())]));
        assert_rejected(raw, "reserved protocol claim");
    }

    #[test]
    fn non_reserved_token_custom_claim_keys_are_accepted() {
        let mut raw = default_raw_config();
        raw.token.custom_claims = Some(HashMap::from([("org".to_string(), "example".to_string())]));
        Config::resolve(raw).expect("non-reserved custom claims resolve");
    }
}

#[cfg(test)]
mod base_path_normal_form_tests {
    use super::*;

    fn raw_with_base_path(base_path: Option<&str>) -> RawConfig {
        let mut raw: RawConfig = toml::from_str(include_str!("../../../config/default.toml"))
            .expect("default config should deserialize");
        raw.server.base_path = base_path.map(str::to_string);
        raw
    }

    /// Every tolerated sloppy spelling of `[server] base_path` lands on its
    /// canonical form: unset stays unset, empty/root fold to unset, one
    /// trailing slash is trimmed, and a residual root (`"//"`) folds to unset.
    #[test]
    fn normalise_base_path_canonicalises_unset_root_and_trailing_slash() {
        assert_eq!(normalise_base_path(None), None, "unset must stay unset");
        assert_eq!(normalise_base_path(Some(String::new())), None);
        assert_eq!(normalise_base_path(Some("/".to_string())), None);
        assert_eq!(normalise_base_path(Some("//".to_string())), None);
        assert_eq!(
            normalise_base_path(Some("/prod/".to_string())),
            Some("/prod".to_string()),
            "one trailing slash must be trimmed"
        );
        assert_eq!(
            normalise_base_path(Some("/prod".to_string())),
            Some("/prod".to_string()),
            "an already-canonical value must pass through unchanged"
        );
    }

    /// Normalisation never invents path structure: a missing leading slash is
    /// left for resolution to reject by name.
    #[test]
    fn normalise_base_path_leaves_missing_leading_slash_for_resolve_to_reject() {
        assert_eq!(
            normalise_base_path(Some("prod".to_string())),
            Some("prod".to_string())
        );
    }

    /// The load-time contract: sloppy-but-tolerated spellings resolve to their
    /// canonical forms, and a value with no leading slash fails resolution
    /// naming the field.
    #[test]
    fn resolve_yields_load_time_base_path_contract() {
        for (input, expected) in [
            (None, None),
            (Some(""), None),
            (Some("/"), None),
            (Some("/prod/"), Some("/prod")),
            (Some("/prod"), Some("/prod")),
        ] {
            let config = Config::resolve(raw_with_base_path(input))
                .expect("tolerated base_path spellings must resolve");
            assert_eq!(config.server.base_path.as_deref(), expected);
        }

        let Error::ConfigError { detail } = Config::resolve(raw_with_base_path(Some("prod")))
            .expect_err("base_path without a leading slash must be rejected")
        else {
            unreachable!("expected ConfigError");
        };
        assert!(
            detail.contains("server.base_path"),
            "detail must name the field: {detail}"
        );
        assert!(
            detail.contains("prod"),
            "detail must echo the offending value: {detail}"
        );
    }

    /// The shared body ceiling default survives resolution.
    #[test]
    fn max_request_body_bytes_defaults_to_two_mebibytes() {
        let config = Config::resolve(raw_with_base_path(None)).expect("default config resolves");
        assert_eq!(
            config.server.max_request_body_bytes,
            DEFAULT_MAX_REQUEST_BODY_BYTES
        );
    }
}

#[cfg(test)]
mod oauth21_server_config_tests {
    use super::*;

    fn default_raw_config() -> RawConfig {
        toml::from_str(include_str!("../../../config/default.toml"))
            .expect("default config should deserialize")
    }

    fn assert_rejected(raw: RawConfig, fragment: &str) {
        let Error::ConfigError { detail } =
            Config::resolve(raw).expect_err("config should be rejected")
        else {
            unreachable!("expected ConfigError");
        };
        assert!(
            detail.contains(fragment),
            "error {detail:?} should mention {fragment:?}"
        );
    }

    fn oidc_provider(issuer: &str) -> RawProviderConfig {
        RawProviderConfig {
            adapter: "oidc".to_string(),
            extra: HashMap::from([
                (
                    "issuer".to_string(),
                    toml::Value::String(issuer.to_string()),
                ),
                (
                    "client_id".to_string(),
                    toml::Value::String("upstream-client".to_string()),
                ),
            ]),
        }
    }

    /// The spec's `[oauth21]` example, parsed through serde exactly as an
    /// operator would write it.
    const SPEC_EXAMPLE: &str = r#"
enabled = true
issuer = "https://auth.example.com"
upstream_provider = "microsoft"
upstream_redirect_uri = "https://auth.example.com/callback"
consent_url = "https://auth.example.com/oauth/consent"
tx_ttl = "10m"
auth_code_ttl = "60s"
consent_cookie_name = "oidc_exchange_oauth_tx"
consent_cookie_path = "/oauth/consent"

[clients.claude_desktop]
client_id = "claude-desktop"
client_name = "Claude Desktop"
client_uri = "https://claude.ai"
logo_uri = "https://claude.ai/icon.png"
redirect_uris = ["http://127.0.0.1:8765/callback"]
token_endpoint_auth_method = "none"

[resources.mcp]
uri = "https://mcp.example.com"
scopes = ["mcp:read", "mcp:write"]

[resources.files]
uri = "https://files.example.com"
scopes = ["files:read", "mcp:read"]
"#;

    /// A complete, enabled configuration: the spec example plus the
    /// `microsoft` upstream it names.
    fn enabled_raw() -> RawConfig {
        let mut raw = default_raw_config();
        raw.oauth21 = toml::from_str(SPEC_EXAMPLE).expect("spec example deserializes");
        raw.providers.insert(
            "microsoft".to_string(),
            oidc_provider("https://login.microsoftonline.com/tenant/v2.0"),
        );
        raw
    }

    fn client(client_id: &str, redirect_uris: &[&str]) -> RawOAuth21ClientConfig {
        RawOAuth21ClientConfig {
            client_id: client_id.to_string(),
            client_name: format!("{client_id} app"),
            client_uri: None,
            logo_uri: None,
            redirect_uris: redirect_uris.iter().map(|uri| uri.to_string()).collect(),
            token_endpoint_auth_method: None,
        }
    }

    // ── defaults ────────────────────────────────────────────────────────

    #[test]
    fn committed_defaults_resolve_disabled_with_documented_values() {
        let config = Config::resolve(default_raw_config()).expect("default resolves");
        let oauth21 = &config.oauth21;
        assert!(!oauth21.enabled);
        assert_eq!(oauth21.tx_ttl.as_secs(), 600);
        assert_eq!(oauth21.auth_code_ttl.as_secs(), 60);
        assert_eq!(
            oauth21.consent_cookie_name.as_str(),
            "oidc_exchange_oauth_tx"
        );
        assert!(oauth21.consent_cookie_path.is_none());
        assert!(oauth21.clients.is_empty());
        assert_eq!(
            oauth21.effective_issuer,
            config.server.issuer.as_str().trim_end_matches('/')
        );
        assert_eq!(oauth21.effective_consent_cookie_path(), "/");
    }

    #[test]
    fn compiled_raw_defaults_match_the_committed_defaults() {
        let compiled = RawOAuth21Config::default();
        let committed = default_raw_config().oauth21;
        assert_eq!(compiled.enabled, committed.enabled);
        assert_eq!(compiled.tx_ttl, committed.tx_ttl);
        assert_eq!(compiled.auth_code_ttl, committed.auth_code_ttl);
        assert_eq!(compiled.consent_cookie_name, committed.consent_cookie_name);
    }

    // ── a complete enabled configuration ────────────────────────────────

    #[test]
    fn spec_example_resolves_with_every_field_lifted() {
        let config = Config::resolve(enabled_raw()).expect("spec example resolves");
        let oauth21 = &config.oauth21;
        assert!(oauth21.enabled);
        assert_eq!(oauth21.effective_issuer, "https://auth.example.com");
        assert_eq!(oauth21.upstream_provider.as_deref(), Some("microsoft"));
        assert_eq!(
            oauth21.upstream_redirect_uri.as_ref().map(HttpsUrl::as_str),
            Some("https://auth.example.com/callback")
        );
        assert_eq!(
            oauth21.consent_url.as_ref().map(HttpsUrl::as_str),
            Some("https://auth.example.com/oauth/consent")
        );
        assert_eq!(oauth21.effective_consent_cookie_path(), "/oauth/consent");
        assert_eq!(
            oauth21.scopes_supported(),
            vec!["files:read", "mcp:read", "mcp:write"]
        );

        let client = oauth21
            .find_client_by_id("claude-desktop")
            .expect("static client");
        let resolved = client.to_resolved_client();
        assert_eq!(resolved.client_name, "Claude Desktop");
        assert_eq!(resolved.client_uri.as_deref(), Some("https://claude.ai"));
        assert_eq!(
            resolved.redirect_uris,
            vec!["http://127.0.0.1:8765/callback"]
        );
        assert_eq!(
            resolved.token_endpoint_auth_method,
            crate::domain::TokenEndpointAuthMethod::None
        );
        assert!(oauth21.find_client_by_id("Claude-Desktop").is_none());
    }

    #[test]
    fn effective_issuer_falls_back_to_server_issuer_and_trims_trailing_slashes() {
        let mut raw = enabled_raw();
        raw.oauth21.issuer = Some("https://auth.example.com/tenant//".to_string());
        let config = Config::resolve(raw).expect("resolves");
        assert_eq!(
            config.oauth21.effective_issuer,
            "https://auth.example.com/tenant"
        );

        let mut raw = enabled_raw();
        raw.oauth21.issuer = None;
        raw.server.issuer = "https://server.example.com/".to_string();
        let config = Config::resolve(raw).expect("resolves");
        assert_eq!(
            config.oauth21.effective_issuer,
            "https://server.example.com"
        );
        assert_eq!(
            config.server.issuer.as_str(),
            "https://server.example.com/",
            "server.issuer itself stays verbatim for first-party tokens"
        );
    }

    #[test]
    fn consent_cookie_path_defaults_to_the_consent_url_path() {
        let mut raw = enabled_raw();
        raw.oauth21.consent_cookie_path = None;
        raw.oauth21.consent_url = Some("https://auth.example.com/oauth/consent/".to_string());
        let config = Config::resolve(raw).expect("resolves");
        assert_eq!(
            config.oauth21.effective_consent_cookie_path(),
            "/oauth/consent/",
            "emitted verbatim, trailing slash kept"
        );

        let mut raw = enabled_raw();
        raw.oauth21.consent_cookie_path = None;
        raw.oauth21.consent_url = Some("https://auth.example.com".to_string());
        let config = Config::resolve(raw).expect("resolves");
        assert_eq!(config.oauth21.effective_consent_cookie_path(), "/");

        let mut raw = enabled_raw();
        raw.oauth21.consent_cookie_path = Some("/api/oauth/consent".to_string());
        let config = Config::resolve(raw).expect("resolves");
        assert_eq!(
            config.oauth21.effective_consent_cookie_path(),
            "/api/oauth/consent",
            "an explicit path need not be a prefix of consent_url's path"
        );
    }

    // ── cross-field completeness (enabled only) ─────────────────────────

    #[test]
    fn enabled_requires_upstream_provider_redirect_uri_and_consent_url() {
        let mut raw = enabled_raw();
        raw.oauth21.upstream_provider = None;
        assert_rejected(raw, "oauth21.upstream_provider is required");

        let mut raw = enabled_raw();
        raw.oauth21.upstream_redirect_uri = None;
        assert_rejected(raw, "oauth21.upstream_redirect_uri is required");

        let mut raw = enabled_raw();
        raw.oauth21.consent_url = None;
        assert_rejected(raw, "oauth21.consent_url is required");
    }

    #[test]
    fn disabled_skips_every_cross_field_requirement() {
        let mut raw = enabled_raw();
        raw.oauth21.enabled = false;
        raw.oauth21.upstream_provider = Some("missing".to_string());
        raw.oauth21.upstream_redirect_uri = None;
        raw.oauth21.consent_url = Some("https://auth.example.com/a;b".to_string());
        raw.oauth21.consent_cookie_path = None;
        raw.oauth21.resources.clear();
        raw.oauth21.clients.insert(
            "dup".to_string(),
            client("claude-desktop", &["https://a.example/cb"]),
        );
        let config = Config::resolve(raw).expect("a disabled server is not cross-checked");
        assert!(!config.oauth21.enabled);
        assert_eq!(config.oauth21.effective_consent_cookie_path(), "/");
    }

    #[test]
    fn upstream_provider_must_name_a_configured_oidc_provider() {
        let mut raw = enabled_raw();
        raw.oauth21.upstream_provider = Some("nope".to_string());
        assert_rejected(raw, "does not name a configured");

        let mut raw = enabled_raw();
        raw.providers.insert(
            "apple".to_string(),
            RawProviderConfig {
                adapter: "apple".to_string(),
                extra: HashMap::new(),
            },
        );
        raw.oauth21.upstream_provider = Some("apple".to_string());
        assert_rejected(raw, "adapter = \"oidc\"");
    }

    #[test]
    fn enabled_requires_at_least_one_resource() {
        let mut raw = enabled_raw();
        raw.oauth21.resources.clear();
        assert_rejected(raw, "at least one");
    }

    #[test]
    fn static_client_ids_must_be_distinct_when_enabled() {
        let mut raw = enabled_raw();
        raw.oauth21.clients.insert(
            "dup".to_string(),
            client("claude-desktop", &["https://a.example/cb"]),
        );
        assert_rejected(raw, "every client_id must be unique");
    }

    #[test]
    fn effective_issuer_must_carry_no_query_or_fragment() {
        for issuer in ["https://auth.example.com?x=1", "https://auth.example.com#f"] {
            let mut raw = enabled_raw();
            raw.oauth21.issuer = Some(issuer.to_string());
            assert_rejected(raw, "oauth21.issuer");
        }
        // The server.issuer fallback is checked only when it is the OAuth
        // 2.1 issuer.
        let mut raw = enabled_raw();
        raw.oauth21.issuer = None;
        raw.server.issuer = "https://auth.example.com/?tenant=1".to_string();
        assert_rejected(raw, "server.issuer");

        let mut raw = default_raw_config();
        raw.server.issuer = "https://auth.example.com/?tenant=1".to_string();
        Config::resolve(raw).expect("irrelevant while oauth21 is disabled");
    }

    // ── closed field domains (always) ───────────────────────────────────

    #[test]
    fn oauth21_urls_are_https_and_shaped_per_field() {
        let mut raw = enabled_raw();
        raw.oauth21.consent_url = Some("http://auth.example.com/consent".to_string());
        assert_rejected(raw, "oauth21.consent_url");

        for consent_url in [
            "https://auth.example.com/consent?x=1",
            "https://auth.example.com/consent#f",
            "https:///consent",
        ] {
            let mut raw = enabled_raw();
            raw.oauth21.consent_url = Some(consent_url.to_string());
            assert_rejected(raw, "oauth21.consent_url");
        }

        let mut raw = enabled_raw();
        raw.oauth21.upstream_redirect_uri = Some("https://auth.example.com/callback#f".to_string());
        assert_rejected(raw, "oauth21.upstream_redirect_uri");
        let mut raw = enabled_raw();
        raw.oauth21.upstream_redirect_uri =
            Some("https://auth.example.com/callback?tenant=a".to_string());
        Config::resolve(raw).expect("upstream_redirect_uri may carry a query");

        let mut raw = default_raw_config();
        raw.oauth21.issuer = Some("http://auth.example.com".to_string());
        assert_rejected(raw, "oauth21.issuer");
    }

    #[test]
    fn ttls_are_strictly_positive_and_capped() {
        for (tx_ttl, ok) in [("0s", false), ("1s", true), ("1h", true), ("61m", false)] {
            let mut raw = default_raw_config();
            raw.oauth21.tx_ttl = tx_ttl.to_string();
            assert_eq!(Config::resolve(raw).is_ok(), ok, "tx_ttl = {tx_ttl}");
        }
        for (ttl, ok) in [("0s", false), ("1s", true), ("10m", true), ("601s", false)] {
            let mut raw = default_raw_config();
            raw.oauth21.auth_code_ttl = ttl.to_string();
            assert_eq!(Config::resolve(raw).is_ok(), ok, "auth_code_ttl = {ttl}");
        }
        let mut raw = default_raw_config();
        raw.oauth21.tx_ttl = "61m".to_string();
        assert_rejected(raw, "oauth21.tx_ttl");
    }

    #[test]
    fn consent_cookie_name_is_an_rfc6265_token() {
        for name in [
            "",
            "has space",
            "semi;colon",
            "eq=",
            "quote\"",
            "é",
            &"a".repeat(65),
        ] {
            let mut raw = default_raw_config();
            raw.oauth21.consent_cookie_name = name.to_string();
            assert_rejected(raw, "oauth21.consent_cookie_name");
        }
        for name in ["oidc_exchange_oauth_tx", "__Host-tx", "a", &"a".repeat(64)] {
            assert!(CookieName::parse(name).is_ok(), "{name:?} is a valid token");
        }
    }

    #[test]
    fn invalid_explicit_consent_cookie_paths_are_rejected_at_load() {
        let long = format!("/{}", "a".repeat(256));
        for path in [
            "",
            "oauth",
            "/a b",
            "/a\tb",
            "/a\u{7}b",
            "/a\r\nSet-Cookie: x",
            "/a;b",
            "/a?b",
            "/a#b",
            "/a\\b",
            "/a/./b",
            "/a/../b",
            "/..",
            "/.",
            "/a/%2e%2e/b",
            "/é",
            long.as_str(),
        ] {
            let mut raw = enabled_raw();
            raw.oauth21.consent_cookie_path = Some(path.to_string());
            assert_rejected(raw, "oauth21.consent_cookie_path");

            // Closed domain: rejected even while the server is disabled.
            let mut raw = default_raw_config();
            raw.oauth21.consent_cookie_path = Some(path.to_string());
            assert_rejected(raw, "oauth21.consent_cookie_path");
        }
        for path in [
            "/",
            "/oauth",
            "/oauth/consent/",
            "/a.b/c..d",
            &format!("/{}", "a".repeat(255)),
        ] {
            assert!(CookiePath::parse(path).is_ok(), "{path:?} is a valid path");
        }
    }

    #[test]
    fn derived_consent_cookie_path_is_validated_when_enabled() {
        let long = format!("https://auth.example.com/{}", "a".repeat(256));
        for consent_url in [
            "https://auth.example.com/a;b",
            "https://auth.example.com/a/../consent",
            long.as_str(),
        ] {
            let mut raw = enabled_raw();
            raw.oauth21.consent_cookie_path = None;
            raw.oauth21.consent_url = Some(consent_url.to_string());
            assert_rejected(raw, "oauth21.consent_url (URL path component)");

            // An explicit, valid path sidesteps the derived one.
            let mut raw = enabled_raw();
            raw.oauth21.consent_cookie_path = Some("/oauth".to_string());
            raw.oauth21.consent_url = Some(consent_url.to_string());
            let config = Config::resolve(raw).expect("explicit path wins");
            assert_eq!(config.oauth21.effective_consent_cookie_path(), "/oauth");
        }
    }

    // ── [oauth21.clients.<name>] ────────────────────────────────────────

    #[test]
    fn admitted_redirect_uri_forms() {
        for uri in [
            "https://app.example.com/callback",
            "https://app.example.com:8443/cb?x=1",
            "http://127.0.0.1:8765/callback",
            "http://localhost/callback",
            "http://LOCALHOST:9/cb",
            "HTTP://127.0.0.1/cb",
            "http://[::1]:9000/cb",
            "http://127.0.0.1",
            "com.example.app:/callback",
            "com.example.app:callback",
        ] {
            validate_redirect_uri("f", uri)
                .unwrap_or_else(|e| panic!("{uri:?} should be admitted: {e}"));
        }
    }

    #[test]
    fn refused_redirect_uri_forms() {
        let long = format!("https://app.example.com/{}", "a".repeat(2048));
        for uri in [
            "",
            "http://example.com/cb",
            "http://127.0.0.1.evil.example/cb",
            "http://localhost.evil.example/cb",
            "http://[::2]/cb",
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,hi",
            "vbscript:msgbox",
            "blob:https://app.example.com/uuid",
            "file:///etc/passwd",
            "https://app.example.com/cb#frag",
            "https://user@app.example.com/cb",
            "https://user:pw@app.example.com/cb",
            "http://user@127.0.0.1/cb",
            "https:///cb",
            "https:app.example.com/cb",
            "relative/path",
            "/cb",
            "https://app.example.com/a b",
            "https://app.example.com/cb\n",
            " https://app.example.com/cb",
            long.as_str(),
        ] {
            assert!(
                validate_redirect_uri("oauth21.clients.x.redirect_uris", uri).is_err(),
                "{uri:?} must be refused"
            );
        }
    }

    #[test]
    fn client_entries_are_validated_at_load() {
        let with = |mutate: &dyn Fn(&mut RawOAuth21ClientConfig)| {
            let mut raw = default_raw_config();
            let mut entry = client("c", &["https://app.example.com/cb"]);
            mutate(&mut entry);
            raw.oauth21.clients.insert("c".to_string(), entry);
            raw
        };
        Config::resolve(with(&|_| {})).expect("a valid client resolves");

        assert_rejected(
            with(&|c| c.client_id = " ".to_string()),
            "oauth21.clients.c.client_id",
        );
        assert_rejected(
            with(&|c| c.client_id = "x".repeat(2049)),
            "oauth21.clients.c.client_id",
        );
        assert_rejected(
            with(&|c| c.client_name = String::new()),
            "oauth21.clients.c.client_name",
        );
        assert_rejected(
            with(&|c| c.redirect_uris.clear()),
            "oauth21.clients.c.redirect_uris: must be non-empty",
        );
        assert_rejected(
            with(&|c| {
                c.redirect_uris
                    .push("https://app.example.com/cb".to_string())
            }),
            "duplicate entry",
        );
        assert_rejected(
            with(&|c| {
                c.redirect_uris
                    .push("http://app.example.com/cb".to_string())
            }),
            "oauth21.clients.c.redirect_uris",
        );
        assert_rejected(
            with(&|c| c.token_endpoint_auth_method = Some("client_secret_basic".to_string())),
            "oauth21.clients.c.token_endpoint_auth_method",
        );
        Config::resolve(with(&|c| {
            c.token_endpoint_auth_method = Some("none".to_string())
        }))
        .expect("explicit none resolves");
        assert_rejected(
            with(&|c| c.client_uri = Some("http://app.example.com".to_string())),
            "oauth21.clients.c.client_uri",
        );
        assert_rejected(
            with(&|c| c.logo_uri = Some("ftp://app.example.com/logo".to_string())),
            "oauth21.clients.c.logo_uri",
        );
    }

    #[test]
    fn unknown_client_keys_are_refused_by_serde() {
        let result: Result<RawOAuth21Config, _> = toml::from_str(
            r#"
[clients.c]
client_id = "c"
client_name = "C"
redirect_uris = ["https://app.example.com/cb"]
client_secret = "nope"
"#,
        );
        assert!(result.is_err(), "client_secret is not a static-client key");
    }

    // ── [providers.<name>].authorization_endpoint ───────────────────────

    #[test]
    fn provider_authorization_endpoint_is_an_optional_https_url() {
        let mut raw = enabled_raw();
        raw.providers
            .get_mut("microsoft")
            .expect("provider")
            .extra
            .insert(
                "authorization_endpoint".to_string(),
                toml::Value::String("https://login.example.com/authorize".to_string()),
            );
        let config = Config::resolve(raw).expect("resolves");
        assert_eq!(
            config.providers["microsoft"]
                .authorization_endpoint
                .as_ref()
                .map(HttpsUrl::as_str),
            Some("https://login.example.com/authorize")
        );

        let config = Config::resolve(enabled_raw()).expect("resolves");
        assert!(config.providers["microsoft"]
            .authorization_endpoint
            .is_none());

        let mut raw = enabled_raw();
        raw.providers
            .get_mut("microsoft")
            .expect("provider")
            .extra
            .insert(
                "authorization_endpoint".to_string(),
                toml::Value::String("http://login.example.com/authorize".to_string()),
            );
        assert_rejected(raw, "providers.microsoft.authorization_endpoint");
    }

    // ── [oauth21.cimd] ──────────────────────────────────────────────────

    fn cimd_enabled_raw() -> RawConfig {
        let mut raw = enabled_raw();
        raw.oauth21.cimd.enabled = true;
        raw
    }

    #[test]
    fn cimd_committed_defaults_resolve_disabled() {
        let config = Config::resolve(default_raw_config()).expect("default resolves");
        let cimd = &config.oauth21.cimd;
        assert_eq!(cimd, &CimdConfig::default());
        assert!(!cimd.enabled);
        assert_eq!(cimd.max_body_bytes, 16_384);
        assert_eq!(cimd.timeout_ms(), 5000);
        assert_eq!(cimd.cache_ttl_secs(), 300);
        assert_eq!(cimd.max_cache_entries, 256);
        assert!(cimd.allowed_hosts.is_empty() && cimd.blocked_hosts.is_empty());
        // The serde default (section omitted entirely) equals the committed block.
        let mut raw = default_raw_config();
        raw.oauth21.cimd = RawCimdConfig::default();
        assert_eq!(
            Config::resolve(raw).expect("resolves").oauth21.cimd,
            CimdConfig::default()
        );
    }

    #[test]
    fn cimd_section_parses_from_toml_and_rejects_unknown_keys() {
        let raw: RawOAuth21Config = toml::from_str(
            r#"
[cimd]
enabled = false
max_body_bytes = 2048
timeout_ms = 750
cache_ttl = "90s"
max_cache_entries = 8
allowed_hosts = ["*.Example.com", "claude.ai.", "staging.example.com:8443"]
blocked_hosts = ["admin.example.com"]
"#,
        )
        .expect("deserializes");
        let cimd = CimdConfig::resolve(raw.cimd).expect("resolves");
        assert_eq!(cimd.max_body_bytes, 2048);
        assert_eq!(cimd.timeout, std::time::Duration::from_millis(750));
        assert_eq!(cimd.cache_ttl_secs(), 90);
        assert_eq!(cimd.max_cache_entries, 8);
        let rendered: Vec<String> = cimd.allowed_hosts.iter().map(ToString::to_string).collect();
        assert_eq!(
            rendered,
            vec!["*.example.com", "claude.ai", "staging.example.com:8443"]
        );

        assert!(toml::from_str::<RawOAuth21Config>("[cimd]\nbogus = 1\n").is_err());
    }

    #[test]
    fn cimd_closed_numeric_domains_are_enforced_even_when_disabled() {
        type Mutation = fn(&mut RawCimdConfig);
        let cases: Vec<(Mutation, &str)> = vec![
            (|c| c.max_body_bytes = 1023, "oauth21.cimd.max_body_bytes"),
            (|c| c.max_body_bytes = 65_537, "oauth21.cimd.max_body_bytes"),
            (|c| c.timeout_ms = 499, "oauth21.cimd.timeout_ms"),
            (|c| c.timeout_ms = 30_001, "oauth21.cimd.timeout_ms"),
            (|c| c.cache_ttl = "0s".into(), "oauth21.cimd.cache_ttl"),
            (|c| c.cache_ttl = "25h".into(), "oauth21.cimd.cache_ttl"),
            (|c| c.cache_ttl = "soon".into(), "oauth21.cimd.cache_ttl"),
            (
                |c| c.max_cache_entries = 0,
                "oauth21.cimd.max_cache_entries",
            ),
            (
                |c| c.max_cache_entries = 4097,
                "oauth21.cimd.max_cache_entries",
            ),
            (
                |c| c.allowed_hosts = vec!["a.example".into(); 257],
                "oauth21.cimd.allowed_hosts",
            ),
            (
                |c| c.blocked_hosts = vec!["a.example".into(); 257],
                "oauth21.cimd.blocked_hosts",
            ),
            (
                |c| c.blocked_hosts = vec!["https://a.example".into()],
                "oauth21.cimd.blocked_hosts[0]",
            ),
        ];
        for (mutate, field) in cases {
            let mut raw = default_raw_config();
            mutate(&mut raw.oauth21.cimd);
            assert_rejected(raw, field);
        }

        // Inclusive boundaries resolve.
        let mut raw = default_raw_config();
        raw.oauth21.cimd.max_body_bytes = 1024;
        raw.oauth21.cimd.timeout_ms = 500;
        raw.oauth21.cimd.cache_ttl = "1s".into();
        raw.oauth21.cimd.max_cache_entries = 1;
        raw.oauth21.cimd.allowed_hosts = vec!["a.example".into(); 256];
        Config::resolve(raw).expect("lower bounds are inclusive");
        let mut raw = default_raw_config();
        raw.oauth21.cimd.max_body_bytes = 65_536;
        raw.oauth21.cimd.timeout_ms = 30_000;
        raw.oauth21.cimd.cache_ttl = "24h".into();
        raw.oauth21.cimd.max_cache_entries = 4096;
        Config::resolve(raw).expect("upper bounds are inclusive");
    }

    /// OAuth 2.1 public clients must rotate refresh tokens, and the switch
    /// is global: the combination is refused at load, while the switch stays
    /// available to a first-party-only deployment.
    #[test]
    fn oauth21_enabled_requires_refresh_rotation() {
        let mut raw = enabled_raw();
        raw.token.refresh_rotation = false;
        assert_rejected(raw, "token.refresh_rotation = false cannot be combined");

        let mut raw = default_raw_config();
        raw.token.refresh_rotation = false;
        let config = Config::resolve(raw).expect("first-party-only may disable rotation");
        assert!(!config.token.refresh_rotation && !config.oauth21.enabled);
    }

    #[test]
    fn cimd_enabled_requires_oauth21_enabled() {
        let mut raw = default_raw_config();
        raw.oauth21.cimd.enabled = true;
        assert_rejected(raw, "requires oauth21.enabled = true");
        let config = Config::resolve(cimd_enabled_raw()).expect("both enabled resolves");
        assert!(config.oauth21.cimd.enabled);
    }

    #[test]
    fn cimd_timeout_must_fit_the_request_timeout_only_when_enabled() {
        let mut raw = default_raw_config();
        raw.server.request_timeout = "2s".into();
        let config = Config::resolve(raw).expect("disabled CIMD is not cross-checked");
        assert_eq!(config.oauth21.cimd.timeout_ms(), 5000);

        let mut raw = cimd_enabled_raw();
        raw.server.request_timeout = "2s".into();
        assert_rejected(raw, "oauth21.cimd.timeout_ms");

        let mut raw = cimd_enabled_raw();
        raw.server.request_timeout = "2s".into();
        raw.oauth21.cimd.timeout_ms = 2000;
        Config::resolve(raw).expect("equal to request_timeout is allowed");
    }

    #[test]
    fn cimd_host_patterns_accept_the_three_forms_normalised() {
        let exact = CimdHostPattern::parse("Claude.AI.").expect("exact");
        assert_eq!(exact.to_string(), "claude.ai");
        assert_eq!(exact.port(), None);
        let wildcard = CimdHostPattern::parse("*.Example.com").expect("wildcard");
        assert_eq!(wildcard.to_string(), "*.example.com");
        let with_port = CimdHostPattern::parse("staging.example.com:8443").expect("host:port");
        assert_eq!(with_port.port(), Some(8443));
        let explicit_443 = CimdHostPattern::parse("a.example:443").expect("host:443");
        assert_eq!(explicit_443.port(), Some(443));
        CimdHostPattern::parse("localhost").expect("single-label exact host");
        CimdHostPattern::parse(&format!("{}.example", "a".repeat(60))).expect("long label");
    }

    #[test]
    fn cimd_host_patterns_reject_everything_else() {
        let long = format!("{}.example", "a.".repeat(130));
        for bad in [
            "",
            " claude.ai",
            "claude .ai",
            "https://claude.ai",
            "claude.ai/path",
            "claude.ai?q",
            "claude.ai#f",
            "user@claude.ai",
            "*.com",
            "*.example.com:443",
            "*.*.example.com",
            "a.*.example.com",
            "*example.com",
            "*",
            "*.",
            "claude.ai:0",
            "claude.ai:65536",
            "claude.ai:",
            "claude.ai:x",
            "127.0.0.1",
            "10.0.0.1:443",
            "2130706433",
            "[::1]",
            "::1",
            "exam%70le.com",
            "ex_ample.com",
            "-a.example.com",
            "a..example.com",
            "clïent.example",
            long.as_str(),
        ] {
            assert!(
                CimdHostPattern::parse(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    fn policy(allowed: &[&str], blocked: &[&str]) -> CimdConfig {
        CimdConfig {
            allowed_hosts: allowed
                .iter()
                .map(|p| CimdHostPattern::parse(p).expect("pattern"))
                .collect(),
            blocked_hosts: blocked
                .iter()
                .map(|p| CimdHostPattern::parse(p).expect("pattern"))
                .collect(),
            ..CimdConfig::default()
        }
    }

    #[test]
    fn cimd_host_policy_allow_and_deny_semantics() {
        use CimdHostPolicyViolation::{Blocked, NotAllowed};

        // Empty allowlist admits any public host.
        assert_eq!(policy(&[], &[]).check_host("anything.example", 443), Ok(()));
        assert_eq!(
            policy(&[], &[]).check_host("anything.example", 8443),
            Ok(())
        );

        // Non-empty allowlist rejects unlisted hosts.
        let p = policy(&["claude.ai"], &[]);
        assert_eq!(p.check_host("claude.ai", 443), Ok(()));
        assert_eq!(p.check_host("evil.example", 443), Err(NotAllowed));
        // An IP literal can never match a pattern.
        assert_eq!(p.check_host("8.8.8.8", 443), Err(NotAllowed));

        // blocked beats allowed.
        let p = policy(&["*.corp.example"], &["admin.corp.example"]);
        assert_eq!(p.check_host("app.corp.example", 443), Ok(()));
        assert_eq!(p.check_host("admin.corp.example", 443), Err(Blocked));

        // Wildcards match subdomains, never the apex.
        let p = policy(&["*.example.com"], &[]);
        assert_eq!(p.check_host("app.example.com", 443), Ok(()));
        assert_eq!(p.check_host("a.b.example.com", 443), Ok(()));
        assert_eq!(p.check_host("example.com", 443), Err(NotAllowed));
        assert_eq!(p.check_host("badexample.com", 443), Err(NotAllowed));

        // Portless blocked entries block every port.
        let p = policy(&[], &["blocked.example", "*.internal.example"]);
        assert_eq!(p.check_host("blocked.example", 443), Err(Blocked));
        assert_eq!(p.check_host("blocked.example", 8443), Err(Blocked));
        assert_eq!(p.check_host("x.internal.example", 8443), Err(Blocked));

        // Portless allowed entries admit 443 only.
        let p = policy(&["claude.ai", "*.example.com"], &[]);
        assert_eq!(p.check_host("claude.ai", 443), Ok(()));
        assert_eq!(p.check_host("claude.ai", 8443), Err(NotAllowed));
        assert_eq!(p.check_host("app.example.com", 8443), Err(NotAllowed));

        // Explicit host:443 matches 443 only; host:8443 matches 8443 only.
        let p = policy(&["a.example:443", "b.example:8443"], &[]);
        assert_eq!(p.check_host("a.example", 443), Ok(()));
        assert_eq!(p.check_host("a.example", 8443), Err(NotAllowed));
        assert_eq!(p.check_host("b.example", 8443), Ok(()));
        assert_eq!(p.check_host("b.example", 443), Err(NotAllowed));
        let p = policy(&[], &["b.example:8443"]);
        assert_eq!(p.check_host("b.example", 8443), Err(Blocked));
        assert_eq!(p.check_host("b.example", 443), Ok(()));

        // Patterns are normalised to lowercase at load; callers pass the
        // lowercase URL host.
        let p = policy(&["Claude.AI"], &["*.EVIL.example"]);
        assert_eq!(p.check_host("claude.ai", 443), Ok(()));
        assert_eq!(p.check_host("x.evil.example", 443), Err(Blocked));
    }
}

/// Load errors never repeat a value that is a secret by nature, even one
/// written directly in the file rather than through a `${VAR}` placeholder.
#[cfg(test)]
mod secret_echo_tests {
    use super::*;

    const SECRET_DIGITS: &str = "98765432109876";

    /// A secret setting given a value of the wrong type is refused, and the
    /// refusal does not quote the value the way serde's own message does. The
    /// loaders deserialize from a merged `toml::Value`, as here.
    #[test]
    fn a_secret_of_the_wrong_type_is_refused_without_its_value() {
        for (table, key) in [
            ("internal_api", "shared_secret"),
            ("user_sync.webhook", "secret"),
            ("repository.postgres", "url"),
            ("session_repository.valkey", "url"),
        ] {
            for value in [SECRET_DIGITS, "98765432109876.5", "true"] {
                let toml = format!("[{table}]\n{key} = {value}\n");
                let tree: toml::Value = toml::from_str(&toml).expect("valid TOML");
                let err = tree
                    .try_into::<RawConfig>()
                    .expect_err("a secret that is not a string is refused")
                    .to_string();
                assert!(
                    !err.contains(value) && err.contains("not shown"),
                    "{table}.{key} = {value}: {err}"
                );
                assert!(err.contains(key), "the error names the key: {err}");
            }
        }
    }

    /// A string secret still deserializes unchanged.
    #[test]
    fn a_secret_string_is_read_as_written() {
        let raw: RawConfig = toml::from_str(
            "[internal_api]\nshared_secret = \"s\"\n\
             [repository.postgres]\nurl = \"postgres://u:p@h/db\"\n",
        )
        .expect("string secrets deserialize");
        assert_eq!(raw.internal_api.shared_secret.as_deref(), Some("s"));
        assert_eq!(
            raw.repository.postgres.map(|pg| pg.url).as_deref(),
            Some("postgres://u:p@h/db")
        );
    }

    /// A URL that an error quotes keeps its host and path but not the
    /// credentials written before the host.
    #[test]
    fn url_errors_do_not_repeat_credentials() {
        let err = HttpsUrl::parse_field(
            "user_sync.webhook.url",
            "http://user:hunter2@hooks.example.com/a@b".to_string(),
        )
        .expect_err("http is refused")
        .to_string();
        assert!(!err.contains("hunter2") && !err.contains("user:"), "{err}");
        assert!(
            err.contains("http://(credentials not shown)@hooks.example.com/a@b"),
            "{err}"
        );

        let err = validate_redirect_uri("redirect_uris", "https://u:pw@app.example/cb#x")
            .expect_err("a fragment is refused")
            .to_string();
        assert!(!err.contains("pw@"), "{err}");

        for (value, shown) in [
            // No credentials: shown as written.
            ("https://issuer.example/path", "https://issuer.example/path"),
            (
                "https://issuer.example/a@b#c",
                "https://issuer.example/a@b#c",
            ),
            ("not a url", "not a url"),
            ("", ""),
            // An @ after the host is not a credential, but a query string can
            // hold a token, so it is not shown either.
            (
                "https://issuer.example/path?q=a@b",
                "https://issuer.example/path?(query not shown)",
            ),
            (
                "http://hooks.example/x?password=hunter2#frag",
                "http://hooks.example/x?(query not shown)",
            ),
            (
                "https://u:hunter2@h.example?token=hunter2",
                "https://(credentials not shown)@h.example?(query not shown)",
            ),
            // A password that holds an @.
            (
                "https://u:hun@ter2@h.example/x",
                "https://(credentials not shown)@h.example/x",
            ),
            // Not well formed: one slash, no scheme, a later `://`.
            (
                "https:/u:hunter2@h.example/x",
                "https:/(credentials not shown)@h.example/x",
            ),
            (
                "u:hunter2@h.example/x",
                "(credentials not shown)@h.example/x",
            ),
            (
                "u:hunter2@h.example/x?next=http://y.example/",
                "(credentials not shown)@h.example/x?(query not shown)",
            ),
            (
                "postgres://u:hunter2@db.example:5432/app?sslmode=require",
                "postgres://(credentials not shown)@db.example:5432/app?(query not shown)",
            ),
        ] {
            assert_eq!(shown_url(value), format!("{shown:?}"), "{value}");
        }

        // A value of several lines stays on one line.
        let shown = shown_url("https://u:hunter2@h.example/a\nb");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert_eq!(shown_url("https://h.example/a\nb").lines().count(), 1);
    }

    /// The summary `config check` prints is the config's `Debug` form. It
    /// shows no connection string, no provider secret and no load warning.
    #[test]
    fn the_printed_config_holds_no_secret_and_no_warning() {
        let raw: RawConfig = toml::from_str(
            r#"
            [server]
            role = "all"
            issuer = "https://auth.example.com"
            request_timeout = "30s"
            [registration]
            mode = "open"
            [token]
            access_token_ttl = "15m"
            refresh_token_ttl = "30d"
            audience = "https://api.example.com"
            [audit]
            adapter = "noop"
            blocking_threshold = "error"
            emit_threshold = "info"
            [telemetry]
            exporter = "none"
            [repository]
            adapter = "postgres"
            [repository.postgres]
            url = "postgres://app:CANARY-pg@db.example/app?password=CANARY-q"
            [session_repository]
            adapter = "valkey"
            [session_repository.valkey]
            url = "redis://:CANARY-valkey@cache.example:6379"
            [user_sync.webhook]
            url = "https://hook:CANARY-userinfo@hooks.example.com/shown-path?token=CANARY-query"
            secret = "CANARY-webhook"
            [providers.idp]
            adapter = "oidc"
            issuer = "https://idp.example.com"
            client_id = "shown-client-id"
            client_secret = "CANARY-client"
            Client_Secret_Next = "CANARY-next"
            db_password = "CANARY-password"
            private_key = "CANARY-key"
            private_key_path = "shown-key-path.pem"
            "#,
        )
        .expect("the fixture deserializes");
        let mut config = Config::resolve(raw).expect("the fixture resolves");
        config.load_warnings = vec![ConfigWarning::UnknownKey {
            path: "CANARY-warning".to_string(),
            source: "a test".to_string(),
        }];

        for printed in [format!("{config:?}"), format!("{config:#?}")] {
            assert!(!printed.contains("CANARY"), "{printed}");
            assert!(!printed.contains("load_warnings"), "{printed}");
            for shown in [
                "shown-client-id",
                "shown-key-path.pem",
                "client_secret",
                "hooks.example.com/shown-path",
                "https://idp.example.com",
            ] {
                assert!(printed.contains(shown), "{shown} is shown: {printed}");
            }
        }
    }
}
