//! Host-based and regex-based request routing for the reverse proxy.
//!
//! When an HTTP request arrives, the router decides which upstream
//! backend should receive it by matching the `Host` header against a
//! configured map of host names. Aliases redirect one host name to
//! another, regex rules match the full request URL when no host entry
//! applies, and unmatched requests fall through to a configurable
//! default entry. Backends are picked from a pool according to the
//! configured [`BalancerStrategy`].

use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use hyper::Uri;
use regex::Regex;

use crate::{AuthCredentialsConfig, BackendConfig, BalancerStrategy, ProxyConfig, RegexRuleConfig};

/// HTTP Basic credentials required to access a host, expressed as the
/// already-encoded `Authorization: Basic <token>` header value so that
/// request-time comparisons are a single byte-string equality check.
#[derive(Debug, Clone)]
pub struct AuthCredentials {
    /// The Base64-encoded `user:pass` token without the `Basic ` prefix.
    pub token: String,
}

impl AuthCredentials {
    fn from_config(config: &AuthCredentialsConfig) -> Self {
        let raw = format!("{}:{}", config.user, config.pass);
        Self {
            token: encode_base64(raw.as_bytes()),
        }
    }
}

/// Errors that can occur while building a [`HostRouter`] from config.
#[derive(Debug)]
pub enum RouterError {
    /// A backend URL failed to parse as a valid [`Uri`].
    InvalidBackend { host: String, url: String },
    /// A host entry was declared with an empty backend list.
    EmptyBackends { host: String },
    /// A regex rule pattern failed to compile.
    InvalidRegex { pattern: String, error: String },
}

impl std::fmt::Display for RouterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RouterError::InvalidBackend { host, url } => {
                write!(f, "Invalid backend URL for host {host}: {url}")
            }
            RouterError::EmptyBackends { host } => {
                write!(f, "Host {host} has no configured backends")
            }
            RouterError::InvalidRegex { pattern, error } => {
                write!(f, "Invalid regex pattern {pattern}: {error}")
            }
        }
    }
}

impl std::error::Error for RouterError {}

/// A single backend within a [`BackendPool`], paired with the runtime
/// metrics that drive smart balancing decisions.
pub struct Backend {
    uri: Uri,
    in_flight: AtomicU64,
    last_release: AtomicU64,
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backend")
            .field("uri", &self.uri)
            .field("in_flight", &self.in_flight.load(Ordering::Relaxed))
            .finish()
    }
}

impl Backend {
    fn new(uri: Uri) -> Self {
        Self {
            uri,
            in_flight: AtomicU64::new(0),
            last_release: AtomicU64::new(0),
        }
    }

    /// Returns the configured backend URL.
    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    /// Returns the current in-flight request count for this backend.
    pub fn in_flight(&self) -> u64 {
        self.in_flight.load(Ordering::Relaxed)
    }
}

/// RAII guard returned by [`BackendPool::pick`] tying a request to the
/// chosen backend.
///
/// While the guard is alive, the in-flight counter is incremented. On
/// [`Drop`] the counter is decremented and the release timestamp is
/// refreshed so that the smart balancer can prefer recently-idle
/// backends on subsequent picks.
pub struct BackendLease<'pool> {
    backend: &'pool Backend,
    tracked: bool,
}

impl<'pool> BackendLease<'pool> {
    fn new(backend: &'pool Backend, tracked: bool) -> Self {
        if tracked {
            backend.in_flight.fetch_add(1, Ordering::Relaxed);
        }
        Self { backend, tracked }
    }

    /// Returns the URL of the leased backend.
    pub fn uri(&self) -> &Uri {
        &self.backend.uri
    }
}

impl Drop for BackendLease<'_> {
    fn drop(&mut self) {
        if self.tracked {
            self.backend.in_flight.fetch_sub(1, Ordering::Relaxed);
            self.backend
                .last_release
                .store(now_micros(), Ordering::Relaxed);
        }
    }
}

/// A pool of backend URLs that can be load-balanced according to a
/// [`BalancerStrategy`].
pub struct BackendPool {
    backends: Vec<Backend>,
    strategy: BalancerStrategy,
    cursor: AtomicUsize,
}

impl std::fmt::Debug for BackendPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendPool")
            .field("backends", &self.backends.len())
            .field("strategy", &self.strategy)
            .finish()
    }
}

impl BackendPool {
    /// Creates a new [`BackendPool`] with the given backends and balancing
    /// strategy.
    pub fn new(backends: Vec<Uri>, strategy: BalancerStrategy) -> Self {
        Self {
            backends: backends.into_iter().map(Backend::new).collect(),
            strategy,
            cursor: AtomicUsize::new(0),
        }
    }

    /// Picks the next backend from the pool according to the configured
    /// [`BalancerStrategy`] and returns a [`BackendLease`] that tracks
    /// the request lifecycle for smart balancing.
    pub fn pick(&self) -> BackendLease<'_> {
        match self.strategy {
            BalancerStrategy::RoundRobin => {
                let index = self.cursor.fetch_add(1, Ordering::Relaxed) % self.backends.len();
                BackendLease::new(&self.backends[index], false)
            }
            BalancerStrategy::Smart => {
                let index = self.pick_smart();
                BackendLease::new(&self.backends[index], true)
            }
        }
    }

    /// Returns the number of backends in the pool.
    pub fn len(&self) -> usize {
        self.backends.len()
    }

    /// Returns whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.backends.is_empty()
    }

    /// Picks the index of the backend with the smallest score. The
    /// score is the in-flight count, with the release timestamp used
    /// as a secondary sort key so that the longest-idle backend wins
    /// ties. The scan is linear, which is faster than a heap for the
    /// typical handful of backends in a pool.
    fn pick_smart(&self) -> usize {
        let mut best = 0;
        let mut best_in_flight = self.backends[0].in_flight.load(Ordering::Relaxed);
        let mut best_release = self.backends[0].last_release.load(Ordering::Relaxed);
        for (index, backend) in self.backends.iter().enumerate().skip(1) {
            let in_flight = backend.in_flight.load(Ordering::Relaxed);
            let release = backend.last_release.load(Ordering::Relaxed);
            if in_flight < best_in_flight || (in_flight == best_in_flight && release < best_release)
            {
                best = index;
                best_in_flight = in_flight;
                best_release = release;
            }
        }
        best
    }
}

/// A compiled regex routing rule, matched against the full request URL
/// when no explicit host entry applies.
pub struct RegexRule {
    pattern: Regex,
    target: String,
}

impl std::fmt::Debug for RegexRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegexRule")
            .field("pattern", &self.pattern.as_str())
            .field("target", &self.target)
            .finish()
    }
}

impl RegexRule {
    /// Compiles a [`RegexRuleConfig`] into a runtime [`RegexRule`].
    pub fn from_config(config: &RegexRuleConfig) -> Result<Self, RouterError> {
        let pattern = Regex::new(&config.pattern).map_err(|error| RouterError::InvalidRegex {
            pattern: config.pattern.clone(),
            error: error.to_string(),
        })?;
        Ok(Self {
            pattern,
            target: config.target.clone(),
        })
    }

    /// Returns the resolved backend URL when the rule matches the
    /// given request URL, applying capture-group substitution to the
    /// target template. Returns [`None`] when the pattern does not
    /// match.
    pub fn resolve(&self, request_url: &str) -> Option<String> {
        let captures = self.pattern.captures(request_url)?;
        let mut resolved = self.target.clone();
        for (index, capture) in captures.iter().enumerate() {
            let placeholder = format!("{{{index}}}");
            let value = capture.map(|capture| capture.as_str()).unwrap_or("");
            resolved = resolved.replace(&placeholder, value);
        }
        Some(resolved)
    }
}

/// Outcome of a router lookup.
pub enum RouteOutcome<'router> {
    /// Forward the request to the given upstream pool, leasing the
    /// chosen backend until the response has been written back.
    Forward(BackendLease<'router>),
    /// Resolve the upstream URL on-the-fly via a matching regex rule.
    /// The pool is internal to the router and the lease tracks the
    /// chosen backend the same way as for host routes.
    ForwardRegex(BackendLease<'router>),
    /// Answer the request with a permanent redirect to the given host
    /// name, preserving scheme, path, and query.
    Redirect(String),
}

/// Routes incoming HTTP requests to backend pools based on the `Host`
/// header value, applying aliases, redirects, and regex rules in order
/// of precedence. Also exposes per-host authentication and error-page
/// metadata used by the request handler.
pub struct HostRouter {
    hosts: HashMap<String, BackendPool>,
    alias: HashMap<String, String>,
    redirect: HashMap<String, String>,
    hsts: std::collections::HashSet<String>,
    regex: Vec<(RegexRule, BackendPool)>,
    auth: HashMap<String, AuthCredentials>,
    error_url: HashMap<String, String>,
    default: String,
    strategy: BalancerStrategy,
    /// Whether existing `X-Forwarded-*` headers from the client should
    /// be preserved (and appended to) instead of overwritten.
    pub trust_origin: bool,
}

impl std::fmt::Debug for HostRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostRouter")
            .field("hosts", &self.hosts.len())
            .field("alias", &self.alias.len())
            .field("redirect", &self.redirect.len())
            .field("hsts", &self.hsts.len())
            .field("regex", &self.regex.len())
            .field("auth", &self.auth.len())
            .field("error_url", &self.error_url.len())
            .field("default", &self.default)
            .field("trust_origin", &self.trust_origin)
            .finish()
    }
}

impl HostRouter {
    /// Builds a [`HostRouter`] from a top-level [`ProxyConfig`].
    ///
    /// All backend URLs are parsed into [`Uri`] values, all regex
    /// rules are compiled, and authentication tokens are pre-encoded
    /// once at startup so that request-time routing stays on the fast
    /// path.
    pub fn from_config(config: &ProxyConfig) -> Result<Self, RouterError> {
        let routing = &config.routing;
        let mut hosts = HashMap::with_capacity(routing.hosts.len());
        for (host, backend) in &routing.hosts {
            let urls = match backend {
                BackendConfig::Single(url) => vec![url.clone()],
                BackendConfig::Many(urls) => urls.clone(),
            };
            if urls.is_empty() {
                return Err(RouterError::EmptyBackends { host: host.clone() });
            }
            let mut backends = Vec::with_capacity(urls.len());
            for url in urls {
                let uri = url
                    .parse::<Uri>()
                    .map_err(|_| RouterError::InvalidBackend {
                        host: host.clone(),
                        url: url.clone(),
                    })?;
                backends.push(uri);
            }
            hosts.insert(host.clone(), BackendPool::new(backends, routing.strategy));
        }

        let mut regex = Vec::with_capacity(routing.regex.len());
        for rule in &routing.regex {
            let compiled = RegexRule::from_config(rule)?;
            let target_uri =
                rule.target
                    .parse::<Uri>()
                    .map_err(|_| RouterError::InvalidBackend {
                        host: rule.pattern.clone(),
                        url: rule.target.clone(),
                    })?;
            // For regex rules, the pool always carries a single
            // entry holding the literal target URL; capture-group
            // substitution happens inside ProxyService when the URI
            // is rewritten for the upstream call
            let pool = BackendPool::new(vec![target_uri], routing.strategy);
            regex.push((compiled, pool));
        }

        let hsts = routing
            .hsts
            .iter()
            .map(|host| host.to_ascii_lowercase())
            .collect();

        let auth = routing
            .auth
            .iter()
            .map(|(host, credentials)| {
                (
                    host.to_ascii_lowercase(),
                    AuthCredentials::from_config(credentials),
                )
            })
            .collect();

        let error_url = routing
            .error_url
            .iter()
            .map(|(host, url)| (host.to_ascii_lowercase(), url.clone()))
            .collect();

        Ok(Self {
            hosts,
            alias: routing.alias.clone(),
            redirect: routing.redirect.clone(),
            hsts,
            regex,
            auth,
            error_url,
            default: routing.default.clone(),
            strategy: routing.strategy,
            trust_origin: config.trust_origin,
        })
    }

    /// Resolves the routing outcome for a request directed at the
    /// given host name and full URL.
    ///
    /// Resolution proceeds in this order: alias → redirect → host
    /// table → regex rules → default. The first match wins.
    pub fn resolve(&self, host: &str, request_url: &str) -> Option<RouteOutcome<'_>> {
        let normalized = strip_port(host).to_ascii_lowercase();
        let resolved = self
            .alias
            .get(&normalized)
            .map(|target| target.as_str())
            .unwrap_or(normalized.as_str());

        if let Some(target) = self.redirect.get(resolved) {
            return Some(RouteOutcome::Redirect(target.clone()));
        }

        if let Some(pool) = self.hosts.get(resolved) {
            return Some(RouteOutcome::Forward(pool.pick()));
        }

        for (rule, pool) in &self.regex {
            if rule.pattern.is_match(request_url) {
                return Some(RouteOutcome::ForwardRegex(pool.pick()));
            }
        }

        self.hosts
            .get(&self.default)
            .map(|pool| RouteOutcome::Forward(pool.pick()))
    }

    /// Returns the resolved upstream URL for a regex rule that matches
    /// the given request URL, applying capture-group substitution to
    /// the rule's target template. Returns [`None`] when no rule
    /// matches.
    pub fn resolve_regex_target(&self, request_url: &str) -> Option<String> {
        for (rule, _pool) in &self.regex {
            if let Some(target) = rule.resolve(request_url) {
                return Some(target);
            }
        }
        None
    }

    /// Returns whether the response for the given host should carry
    /// the `Strict-Transport-Security` header.
    pub fn hsts_enabled(&self, host: &str) -> bool {
        let normalized = strip_port(host).to_ascii_lowercase();
        let resolved = self
            .alias
            .get(&normalized)
            .map(|target| target.as_str())
            .unwrap_or(normalized.as_str());
        self.hsts.contains(resolved)
    }

    /// Returns the configured balancer strategy. Exposed so callers
    /// can decide whether smart-balancer instrumentation is worth the
    /// extra atomic operations on the response path.
    pub fn strategy(&self) -> BalancerStrategy {
        self.strategy
    }

    /// Returns the HTTP Basic credentials required for the given host,
    /// or [`None`] when the host does not require authentication.
    pub fn auth_for(&self, host: &str) -> Option<&AuthCredentials> {
        let resolved = self.resolve_host_alias(host);
        self.auth.get(resolved.as_str())
    }

    /// Returns the configured fallback error URL for the given host,
    /// or [`None`] when no fallback is configured.
    pub fn error_url_for(&self, host: &str) -> Option<&str> {
        let resolved = self.resolve_host_alias(host);
        self.error_url
            .get(resolved.as_str())
            .or_else(|| self.error_url.get(&self.default))
            .map(|value| value.as_str())
    }

    /// Resolves a host header value through the alias map, returning
    /// the canonical lookup key.
    fn resolve_host_alias(&self, host: &str) -> String {
        let normalized = strip_port(host).to_ascii_lowercase();
        self.alias.get(&normalized).cloned().unwrap_or(normalized)
    }
}

/// Strips the trailing `:port` suffix from a host header value, if any.
fn strip_port(host: &str) -> &str {
    host.rsplit_once(':').map(|(name, _)| name).unwrap_or(host)
}

/// Encodes the given bytes as standard Base64 with `=` padding, used
/// to build the HTTP Basic `Authorization` token from the configured
/// `user:pass` pair without pulling in a dedicated crate.
fn encode_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity((input.len().div_ceil(3)) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in chunks.by_ref() {
        let triplet = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | chunk[2] as u32;
        output.push(ALPHABET[((triplet >> 18) & 0x3f) as usize] as char);
        output.push(ALPHABET[((triplet >> 12) & 0x3f) as usize] as char);
        output.push(ALPHABET[((triplet >> 6) & 0x3f) as usize] as char);
        output.push(ALPHABET[(triplet & 0x3f) as usize] as char);
    }
    let remainder = chunks.remainder();
    match remainder.len() {
        0 => {}
        1 => {
            let triplet = (remainder[0] as u32) << 16;
            output.push(ALPHABET[((triplet >> 18) & 0x3f) as usize] as char);
            output.push(ALPHABET[((triplet >> 12) & 0x3f) as usize] as char);
            output.push('=');
            output.push('=');
        }
        2 => {
            let triplet = ((remainder[0] as u32) << 16) | ((remainder[1] as u32) << 8);
            output.push(ALPHABET[((triplet >> 18) & 0x3f) as usize] as char);
            output.push(ALPHABET[((triplet >> 12) & 0x3f) as usize] as char);
            output.push(ALPHABET[((triplet >> 6) & 0x3f) as usize] as char);
            output.push('=');
        }
        _ => unreachable!(),
    }
    output
}

/// Returns the current monotonic wall-clock time in microseconds since
/// the UNIX epoch. Used as the smart-balancer secondary sort key.
fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RoutingConfig;

    fn wrap(routing: RoutingConfig) -> ProxyConfig {
        ProxyConfig {
            host: "127.0.0.1".to_string(),
            port: 8443,
            workers: 8,
            trust_origin: false,
            proxy_protocol: false,
            tls: crate::TlsConfig::default(),
            routing,
        }
    }

    fn build_config() -> ProxyConfig {
        let mut routing = RoutingConfig::default();
        routing.hosts.insert(
            "default".to_string(),
            BackendConfig::Single("http://127.0.0.1:9000".to_string()),
        );
        routing.hosts.insert(
            "api.example.com".to_string(),
            BackendConfig::Many(vec![
                "http://10.0.0.1:8080".to_string(),
                "http://10.0.0.2:8080".to_string(),
            ]),
        );
        routing
            .alias
            .insert("www.example.com".to_string(), "default".to_string());
        wrap(routing)
    }

    #[test]
    fn test_strip_port_with_port() {
        assert_eq!(strip_port("example.com:8443"), "example.com");
    }

    #[test]
    fn test_strip_port_without_port() {
        assert_eq!(strip_port("example.com"), "example.com");
    }

    #[test]
    fn test_pool_round_robin_cycles_backends() {
        let backends = vec![
            "http://10.0.0.1:8080".parse::<Uri>().unwrap(),
            "http://10.0.0.2:8080".parse::<Uri>().unwrap(),
        ];
        let pool = BackendPool::new(backends, BalancerStrategy::RoundRobin);
        let first = pool.pick().uri().to_string();
        let second = pool.pick().uri().to_string();
        let third = pool.pick().uri().to_string();
        assert_eq!(first, "http://10.0.0.1:8080/");
        assert_eq!(second, "http://10.0.0.2:8080/");
        assert_eq!(third, first);
    }

    #[test]
    fn test_pool_smart_prefers_least_busy() {
        let backends = vec![
            "http://10.0.0.1:8080".parse::<Uri>().unwrap(),
            "http://10.0.0.2:8080".parse::<Uri>().unwrap(),
        ];
        let pool = BackendPool::new(backends, BalancerStrategy::Smart);
        // First pick goes to backend 0 (tied at 0 in-flight, 0 release;
        // the linear scan retains the first index)
        let lease_one = pool.pick();
        assert_eq!(lease_one.uri().to_string(), "http://10.0.0.1:8080/");
        // Second pick goes to backend 1 since backend 0 has 1 in-flight
        let lease_two = pool.pick();
        assert_eq!(lease_two.uri().to_string(), "http://10.0.0.2:8080/");
        // Third pick is also tied at 1 in-flight, falls back to the
        // first index (backend 0)
        let lease_three = pool.pick();
        assert_eq!(lease_three.uri().to_string(), "http://10.0.0.1:8080/");
    }

    #[test]
    fn test_pool_smart_lease_decrements_on_drop() {
        let backends = vec!["http://10.0.0.1:8080".parse::<Uri>().unwrap()];
        let pool = BackendPool::new(backends, BalancerStrategy::Smart);
        {
            let _lease = pool.pick();
            assert_eq!(pool.backends[0].in_flight(), 1);
        }
        assert_eq!(pool.backends[0].in_flight(), 0);
    }

    #[test]
    fn test_router_resolves_known_host() {
        let router = HostRouter::from_config(&build_config()).unwrap();
        let outcome = router
            .resolve("api.example.com", "http://api.example.com/")
            .unwrap();
        match outcome {
            RouteOutcome::Forward(lease) => {
                assert!(lease.uri().to_string().starts_with("http://10.0.0."));
            }
            other => panic!("Expected Forward, got {:?}", debug_outcome(&other)),
        }
    }

    #[test]
    fn test_router_resolves_alias() {
        let router = HostRouter::from_config(&build_config()).unwrap();
        let outcome = router
            .resolve("www.example.com", "http://www.example.com/")
            .unwrap();
        match outcome {
            RouteOutcome::Forward(lease) => {
                assert_eq!(lease.uri().to_string(), "http://127.0.0.1:9000/");
            }
            other => panic!("Expected Forward, got {:?}", debug_outcome(&other)),
        }
    }

    #[test]
    fn test_router_falls_back_to_default() {
        let router = HostRouter::from_config(&build_config()).unwrap();
        let outcome = router
            .resolve("unknown.example.com", "http://unknown.example.com/")
            .unwrap();
        assert!(matches!(outcome, RouteOutcome::Forward(_)));
    }

    #[test]
    fn test_router_strips_port_from_host() {
        let router = HostRouter::from_config(&build_config()).unwrap();
        let outcome = router
            .resolve("api.example.com:8443", "http://api.example.com/")
            .unwrap();
        assert!(matches!(outcome, RouteOutcome::Forward(_)));
    }

    #[test]
    fn test_router_normalizes_case() {
        let router = HostRouter::from_config(&build_config()).unwrap();
        let outcome = router
            .resolve("API.Example.Com", "http://api.example.com/")
            .unwrap();
        assert!(matches!(outcome, RouteOutcome::Forward(_)));
    }

    #[test]
    fn test_router_returns_none_without_default() {
        let mut routing = RoutingConfig {
            default: "missing".to_string(),
            ..Default::default()
        };
        routing.hosts.insert(
            "api.example.com".to_string(),
            BackendConfig::Single("http://10.0.0.1:8080".to_string()),
        );
        let router = HostRouter::from_config(&wrap(routing)).unwrap();
        assert!(router
            .resolve("unknown.example.com", "http://unknown.example.com/")
            .is_none());
    }

    #[test]
    fn test_router_redirect_takes_precedence() {
        let mut config = build_config();
        config
            .routing
            .redirect
            .insert("old.example.com".to_string(), "new.example.com".to_string());
        let router = HostRouter::from_config(&config).unwrap();
        let outcome = router
            .resolve("old.example.com", "http://old.example.com/page")
            .unwrap();
        match outcome {
            RouteOutcome::Redirect(target) => assert_eq!(target, "new.example.com"),
            other => panic!("Expected Redirect, got {:?}", debug_outcome(&other)),
        }
    }

    #[test]
    fn test_router_hsts_enabled_for_listed_host() {
        let mut config = build_config();
        config.routing.hsts.push("api.example.com".to_string());
        let router = HostRouter::from_config(&config).unwrap();
        assert!(router.hsts_enabled("api.example.com"));
        assert!(router.hsts_enabled("API.Example.Com:8443"));
        assert!(!router.hsts_enabled("default"));
    }

    #[test]
    fn test_router_auth_lookup_through_alias() {
        let mut config = build_config();
        config.routing.auth.insert(
            "default".to_string(),
            AuthCredentialsConfig {
                user: "alice".to_string(),
                pass: "s3cret".to_string(),
            },
        );
        let router = HostRouter::from_config(&config).unwrap();
        let creds = router.auth_for("www.example.com").unwrap();
        // Base64 of "alice:s3cret" is "YWxpY2U6czNjcmV0"
        assert_eq!(creds.token, "YWxpY2U6czNjcmV0");
        assert!(router.auth_for("api.example.com").is_none());
    }

    #[test]
    fn test_router_error_url_falls_back_to_default() {
        let mut config = build_config();
        config.routing.error_url.insert(
            "default".to_string(),
            "http://127.0.0.1:9000/oops".to_string(),
        );
        let router = HostRouter::from_config(&config).unwrap();
        assert_eq!(
            router.error_url_for("unknown.example.com").unwrap(),
            "http://127.0.0.1:9000/oops"
        );
    }

    #[test]
    fn test_encode_base64_known_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"hello world"), "aGVsbG8gd29ybGQ=");
    }

    #[test]
    fn test_router_regex_match_resolves_target() {
        let mut routing = RoutingConfig::default();
        routing.regex.push(RegexRuleConfig {
            pattern: r"^https?://api\..+/v1/(.+)$".to_string(),
            target: "http://api-v1-backend:3000/{1}".to_string(),
        });
        let router = HostRouter::from_config(&wrap(routing)).unwrap();
        let target = router
            .resolve_regex_target("http://api.example.com/v1/users")
            .unwrap();
        assert_eq!(target, "http://api-v1-backend:3000/users");
    }

    #[test]
    fn test_router_regex_match_returns_forward_regex() {
        let mut routing = RoutingConfig::default();
        routing.regex.push(RegexRuleConfig {
            pattern: r"^https?://api\..+/v1/.+$".to_string(),
            target: "http://api-v1-backend:3000".to_string(),
        });
        let router = HostRouter::from_config(&wrap(routing)).unwrap();
        let outcome = router
            .resolve("api.example.com", "http://api.example.com/v1/users")
            .unwrap();
        assert!(matches!(outcome, RouteOutcome::ForwardRegex(_)));
    }

    #[test]
    fn test_router_rejects_invalid_backend() {
        let mut routing = RoutingConfig::default();
        routing.hosts.insert(
            "default".to_string(),
            BackendConfig::Single("not a url".to_string()),
        );
        let result = HostRouter::from_config(&wrap(routing));
        assert!(matches!(result, Err(RouterError::InvalidBackend { .. })));
    }

    #[test]
    fn test_router_rejects_empty_backends() {
        let mut routing = RoutingConfig::default();
        routing
            .hosts
            .insert("default".to_string(), BackendConfig::Many(Vec::new()));
        let result = HostRouter::from_config(&wrap(routing));
        assert!(matches!(result, Err(RouterError::EmptyBackends { .. })));
    }

    #[test]
    fn test_router_rejects_invalid_regex() {
        let mut routing = RoutingConfig::default();
        routing.regex.push(RegexRuleConfig {
            pattern: r"[".to_string(),
            target: "http://backend".to_string(),
        });
        let result = HostRouter::from_config(&wrap(routing));
        assert!(matches!(result, Err(RouterError::InvalidRegex { .. })));
    }

    #[test]
    fn test_router_error_display() {
        let error = RouterError::InvalidBackend {
            host: "default".to_string(),
            url: "bad".to_string(),
        };
        assert!(error.to_string().starts_with("Invalid backend URL"));
        let error = RouterError::EmptyBackends {
            host: "default".to_string(),
        };
        assert!(error.to_string().starts_with("Host default"));
        let error = RouterError::InvalidRegex {
            pattern: "[".to_string(),
            error: "boom".to_string(),
        };
        assert!(error.to_string().starts_with("Invalid regex pattern"));
    }

    /// Renders a [`RouteOutcome`] for assertion failure messages.
    fn debug_outcome(outcome: &RouteOutcome<'_>) -> &'static str {
        match outcome {
            RouteOutcome::Forward(_) => "Forward",
            RouteOutcome::ForwardRegex(_) => "ForwardRegex",
            RouteOutcome::Redirect(_) => "Redirect",
        }
    }
}
