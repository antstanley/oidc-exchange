//! OAuth 2.1 Client ID Metadata Documents (CIMD) client resolution behind a
//! dedicated, SSRF-hardened HTTP boundary.
//!
//! [`CimdClientResolver`] is the only component that fetches a metadata
//! document; it never shares `ProviderTransport`'s client. Resolution order
//! for a `client_id` containing `"://"` (`03-service-flows.md` → CIMD client
//! resolution, steps 3–7):
//!
//! 1. pre-network URL validation (`invalid_url`);
//! 2. literal-IP blocklist and `allowed_hosts` / `blocked_hosts` policy
//!    (`ssrf_blocked`);
//! 3. bounded cache lookup;
//! 4. single-flight + 32-permit gate, then one `GET` through the hardened
//!    client: DNS pinned through [`SsrfSafeDnsResolver`], no proxy, no
//!    redirects, status before body, `Content-Type: application/json`,
//!    streaming byte cap — all inside one `timeout_ms` budget;
//! 5. document validation, then a `Cache-Control`-governed cache write.
//!
//! Every refusal is `Err(Error::CimdRejected { reason, detail })`; `detail`
//! never carries response body bytes or resolved IPs. The resolver holds no
//! `AuditLog`: `oauth_authorize` audits the refusal.
//!
//! [`CompositeClientResolver`] puts the static `[oauth21.clients.*]` lookup
//! ahead of CIMD.

pub mod cache;
pub mod ip_guard;

use std::sync::Arc;

use async_trait::async_trait;
use oidc_exchange_core::config::{CimdConfig, CimdHostPolicyViolation};
use oidc_exchange_core::domain::{
    validate_cimd_client_id_url, validate_cimd_document, CimdClientIdUrl, CimdRejection,
    CimdRejectionReason, ClientMetadataDocument, ResolvedClient,
};
use oidc_exchange_core::error::{Error, Result};
use oidc_exchange_core::ports::ClientResolver;
use reqwest::header::{ACCEPT, CONTENT_TYPE};

use crate::shared::http::{read_bounded_bytes_with_limit, BoundedBodyError};
use crate::static_clients::StaticClientResolver;

pub use cache::{
    cache_ttl_from_headers, CimdCache, CimdFetchOutcome, FetchedDocument,
    MAX_CONCURRENT_CIMD_FETCHES,
};
pub use ip_guard::{
    is_blocked_ip, is_blocked_ipv4, is_blocked_ipv6, is_ssrf_blocked, DnsLookup,
    EmptyDnsAnswerError, SsrfBlockedError, SsrfSafeDnsResolver, TokioDnsLookup,
};

/// The fixed `User-Agent` on every CIMD request.
pub const CIMD_USER_AGENT: &str = concat!("oidc-exchange-cimd/", env!("CARGO_PKG_VERSION"));

/// Test-only fetch-origin override: after every URL, host-policy, and DNS/IP
/// check has run against the original `client_id`, the request is sent over
/// plain `http` to `port` on the host, and the validated DNS answer is
/// replaced by `connect_ip` (a loopback fixture). Never compiled into a
/// release build.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct TestFetchOrigin {
    pub port: u16,
    pub connect_ip: std::net::IpAddr,
}

/// `ClientResolver` for HTTPS-URL `client_id`s via Client ID Metadata
/// Documents, with SSRF hardening and a bounded cache. Construct once per
/// process from the validated `[oauth21.cimd]` section.
pub struct CimdClientResolver {
    config: CimdConfig,
    client: reqwest::Client,
    cache: CimdCache,
    #[cfg(test)]
    test_origin: Option<TestFetchOrigin>,
}

impl std::fmt::Debug for CimdClientResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CimdClientResolver")
            .field("config", &self.config)
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

fn reject(reason: CimdRejectionReason, detail: impl Into<String>) -> CimdRejection {
    CimdRejection::new(reason, detail)
}

impl CimdClientResolver {
    /// Build the resolver and its dedicated hardened client over the OS DNS
    /// resolver ([`TokioDnsLookup`]). Fails only if the TLS backend cannot
    /// initialise (`Error::ConfigError`).
    pub fn new(config: &CimdConfig) -> Result<Self> {
        Self::with_dns_lookup(config, Arc::new(TokioDnsLookup))
    }

    /// [`Self::new`] over a caller-supplied [`DnsLookup`].
    pub fn with_dns_lookup(config: &CimdConfig, lookup: Arc<dyn DnsLookup>) -> Result<Self> {
        let resolver = SsrfSafeDnsResolver::new(lookup);
        let client = build_client(config, resolver, true)?;
        Ok(Self {
            config: config.clone(),
            client,
            cache: CimdCache::new(config.max_cache_entries),
            #[cfg(test)]
            test_origin: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        config: &CimdConfig,
        lookup: Arc<dyn DnsLookup>,
        origin: TestFetchOrigin,
    ) -> Self {
        let mut resolver = SsrfSafeDnsResolver::new(lookup);
        resolver.test_connect_ip = Some(origin.connect_ip);
        let client = build_client(config, resolver, false).expect("test client builds");
        Self {
            config: config.clone(),
            client,
            cache: CimdCache::new(config.max_cache_entries),
            test_origin: Some(origin),
        }
    }

    /// The resolver's bounded cache (for observability and tests).
    pub fn cache(&self) -> &CimdCache {
        &self.cache
    }

    /// Run the CIMD pipeline for `client_id` and return the validated
    /// document, or the [`CimdRejection`] that refused it.
    pub async fn resolve_document(
        &self,
        client_id: &str,
    ) -> std::result::Result<Arc<ClientMetadataDocument>, CimdRejection> {
        let target = validate_cimd_client_id_url(client_id)?;
        self.check_ssrf_policy(&target)?;
        self.cache
            .get_or_fetch(target.as_str(), self.config.timeout, || self.fetch(&target))
            .await
    }

    /// Step 4: the closed IP blocklist for literal hosts (`reqwest` performs
    /// no DNS lookup for them, so this is their only guard), then
    /// `blocked_hosts` / `allowed_hosts`.
    fn check_ssrf_policy(
        &self,
        target: &CimdClientIdUrl,
    ) -> std::result::Result<(), CimdRejection> {
        if target.ip_literal().is_some_and(is_blocked_ip) {
            return Err(reject(
                CimdRejectionReason::SsrfBlocked,
                "client_id host is an IP literal in a blocked range",
            ));
        }
        match self.config.check_host(target.host(), target.port()) {
            Ok(()) => Ok(()),
            Err(CimdHostPolicyViolation::Blocked) => Err(reject(
                CimdRejectionReason::SsrfBlocked,
                format!(
                    "client_id host {}:{} matches oauth21.cimd.blocked_hosts",
                    target.host(),
                    target.port()
                ),
            )),
            Err(CimdHostPolicyViolation::NotAllowed) => Err(reject(
                CimdRejectionReason::SsrfBlocked,
                format!(
                    "client_id host {}:{} is not in oauth21.cimd.allowed_hosts",
                    target.host(),
                    target.port()
                ),
            )),
        }
    }

    fn request_url(&self, target: &CimdClientIdUrl) -> url::Url {
        #[cfg(test)]
        if let Some(origin) = self.test_origin {
            let mut url = target.url().clone();
            url.set_scheme("http").expect("https -> http is allowed");
            url.set_port(Some(origin.port)).expect("port is settable");
            return url;
        }
        target.url().clone()
    }

    /// Steps 6–7: the hardened `GET`, status before body, `Content-Type`,
    /// bounded read, and document validation.
    async fn fetch(
        &self,
        target: &CimdClientIdUrl,
    ) -> std::result::Result<FetchedDocument, CimdRejection> {
        let host = target.host();
        let response = self
            .client
            .get(self.request_url(target))
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| classify_send_error(host, &err))?;

        let status = response.status();
        if status.is_redirection() {
            return Err(reject(
                CimdRejectionReason::SsrfBlocked,
                format!(
                    "GET {host} answered a redirect (HTTP {}); redirects are refused",
                    status.as_u16()
                ),
            ));
        }
        if status != reqwest::StatusCode::OK {
            return Err(reject(
                CimdRejectionReason::FetchFailed,
                format!("GET {host} answered HTTP {}", status.as_u16()),
            ));
        }
        if !is_json_content_type(response.headers()) {
            return Err(reject(
                CimdRejectionReason::InvalidContentType,
                format!("GET {host} did not answer Content-Type: application/json"),
            ));
        }
        let ttl = cache_ttl_from_headers(response.headers(), self.config.cache_ttl);
        let declared = response.content_length();

        let body = read_bounded_bytes_with_limit(response, self.config.max_body_bytes)
            .await
            .map_err(|err| match err {
                BoundedBodyError::OverLimit { limit_bytes } => reject(
                    CimdRejectionReason::Oversized,
                    match declared {
                        Some(length) => format!(
                            "GET {host} declared Content-Length {length} above the \
                             {limit_bytes}-byte limit"
                        ),
                        None => format!("GET {host} body exceeded the {limit_bytes}-byte limit"),
                    },
                ),
                BoundedBodyError::Network(err) if err.is_timeout() => reject(
                    CimdRejectionReason::Timeout,
                    format!("GET {host} timed out reading the body"),
                ),
                BoundedBodyError::Network(_) => reject(
                    CimdRejectionReason::FetchFailed,
                    format!("GET {host} failed while reading the body"),
                ),
            })?;

        let document = validate_cimd_document(target.as_str(), &body)?;
        // The body is dropped here; nothing of it is logged or retained.
        drop(body);
        Ok(FetchedDocument { document, ttl })
    }
}

/// Build the dedicated CIMD client: no proxy, no redirects, pinned
/// resolver, `https_only` (relaxed only by the test constructor), connect and
/// total timeouts of `timeout_ms`, the fixed `User-Agent`, no referer, no
/// retries, and no response decompression.
fn build_client(
    config: &CimdConfig,
    resolver: SsrfSafeDnsResolver,
    https_only: bool,
) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(resolver)
        .no_hickory_dns()
        .https_only(https_only)
        .connect_timeout(config.timeout)
        .timeout(config.timeout)
        .user_agent(CIMD_USER_AGENT)
        .referer(false)
        .retry(reqwest::retry::never())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .build()
        .map_err(|_| Error::ConfigError {
            detail: "failed to build the CIMD HTTP client".to_string(),
        })
}

/// Classify a failed `send`: a [`SsrfBlockedError`] anywhere in the source
/// chain is `ssrf_blocked`; a timeout is `timeout`; anything else
/// (connect/TLS/DNS failure, empty answer) is `fetch_failed`. The detail
/// never embeds library error text, which could carry addresses.
fn classify_send_error(host: &str, err: &reqwest::Error) -> CimdRejection {
    if is_ssrf_blocked(err) {
        reject(
            CimdRejectionReason::SsrfBlocked,
            format!("DNS answer for {host} contains a blocked address"),
        )
    } else if err.is_timeout() {
        reject(
            CimdRejectionReason::Timeout,
            format!("GET {host} timed out"),
        )
    } else {
        let stage = if err.is_connect() {
            "connect"
        } else if err.is_request() {
            "request"
        } else {
            "transport"
        };
        reject(
            CimdRejectionReason::FetchFailed,
            format!("GET {host} failed at the {stage} stage"),
        )
    }
}

/// `Content-Type` present with media type `application/json` (ASCII
/// case-insensitive; parameters such as `; charset=utf-8` permitted).
fn is_json_content_type(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
}

#[async_trait]
impl ClientResolver for CimdClientResolver {
    /// `Ok(None)` for a `client_id` without `"://"` (never a CIMD candidate)
    /// or when `[oauth21.cimd]` is disabled; `Ok(Some(_))` for a validated
    /// document; `Err(Error::CimdRejected { .. })` for every refusal.
    async fn resolve(&self, client_id: &str) -> Result<Option<ResolvedClient>> {
        if !self.config.enabled || !client_id.contains("://") {
            return Ok(None);
        }
        match self.resolve_document(client_id).await {
            Ok(document) => Ok(Some(document.to_resolved_client())),
            Err(rejection) => {
                // `oauth_authorize` audits the refusal and the error mapping
                // logs the warn line; this is the adapter-level breadcrumb.
                tracing::debug!(
                    reason = %rejection.reason,
                    detail = %rejection.detail,
                    "CIMD client_id refused"
                );
                Err(rejection.into())
            }
        }
    }
}

/// The `ClientResolver` `AppService` holds when CIMD is enabled: the static
/// `[oauth21.clients.*]` lookup first (no I/O, wins even for an `https://`
/// key), then the dynamic CIMD resolver only for a non-static `client_id`
/// containing `"://"`; anything else is `Ok(None)`.
pub struct CompositeClientResolver {
    static_clients: StaticClientResolver,
    cimd: Arc<dyn ClientResolver>,
}

impl std::fmt::Debug for CompositeClientResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeClientResolver")
            .field("static_clients", &self.static_clients.len())
            .finish_non_exhaustive()
    }
}

impl CompositeClientResolver {
    /// `cimd` is normally an `Arc<CimdClientResolver>`.
    pub fn new(static_clients: StaticClientResolver, cimd: Arc<dyn ClientResolver>) -> Self {
        Self {
            static_clients,
            cimd,
        }
    }
}

#[async_trait]
impl ClientResolver for CompositeClientResolver {
    async fn resolve(&self, client_id: &str) -> Result<Option<ResolvedClient>> {
        if let Some(client) = self.static_clients.resolve(client_id).await? {
            return Ok(Some(client));
        }
        if !client_id.contains("://") {
            return Ok(None);
        }
        self.cimd.resolve(client_id).await
    }
}

#[cfg(test)]
mod tests;
