//! TOML configuration loading for the reverse proxy server.
//!
//! The server reads a single `config.toml` file at startup to determine
//! bind address, TLS certificates, and per-host routing rules.
//! [`load_config`] parses the file into a strongly-typed [`Config`]
//! hierarchy.

use std::{collections::HashMap, fs, path::Path};

use serde::Deserialize;

/// Top-level configuration for the Tutti-Proxy server.
#[derive(Debug, Deserialize)]
pub struct Config {
    pub proxy: ProxyConfig,
}

/// Proxy server configuration.
#[derive(Debug, Deserialize)]
pub struct ProxyConfig {
    #[serde(default = "default_host")]
    pub host: String,

    #[serde(default = "default_port")]
    pub port: u16,

    #[serde(default = "default_workers")]
    pub workers: usize,

    #[serde(default)]
    pub trust_origin: bool,

    /// Whether the listener should expect a PROXY protocol v1 header
    /// from upstream load balancers and use the announced client
    /// address as the request peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub tls: TlsConfig,

    #[serde(default)]
    pub routing: RoutingConfig,
}

/// TLS certificate configuration.
#[derive(Debug, Deserialize)]
pub struct TlsConfig {
    #[serde(default = "default_cert")]
    pub cert: String,

    #[serde(default = "default_key")]
    pub key: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert: default_cert(),
            key: default_key(),
        }
    }
}

/// Routing configuration with host rules and aliases.
#[derive(Debug, Deserialize)]
pub struct RoutingConfig {
    /// Default host name used when the incoming request does not match
    /// any explicit entry in [`RoutingConfig::hosts`].
    #[serde(default = "default_host_name")]
    pub default: String,

    /// Strategy used to pick a backend from a multi-target pool.
    #[serde(default)]
    pub strategy: BalancerStrategy,

    /// Map of host name to one or more upstream backend URLs.
    #[serde(default)]
    pub hosts: HashMap<String, BackendConfig>,

    /// Map of host name aliases, where each alias resolves to another
    /// host entry in [`RoutingConfig::hosts`].
    #[serde(default)]
    pub alias: HashMap<String, String>,

    /// Map of host name to a permanent redirect target host name.
    /// Requests matching a redirect entry are answered with a 301
    /// without ever reaching the upstream pool.
    #[serde(default)]
    pub redirect: HashMap<String, String>,

    /// Set of host names for which the response should carry the
    /// `Strict-Transport-Security` header.
    #[serde(default)]
    pub hsts: Vec<String>,

    /// Sequence of regex rules evaluated when no explicit host entry
    /// matches the incoming request.
    #[serde(default)]
    pub regex: Vec<RegexRuleConfig>,

    /// Map of host name to HTTP Basic credentials required to access
    /// the host. Hosts not present in the map are not authenticated.
    #[serde(default)]
    pub auth: HashMap<String, AuthCredentialsConfig>,

    /// Map of host name to a fallback URL fetched when the upstream
    /// call fails. The body of the fallback response is streamed back
    /// to the client in place of the synthetic `502` error page.
    #[serde(default)]
    pub error_url: HashMap<String, String>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            default: default_host_name(),
            strategy: BalancerStrategy::default(),
            hosts: HashMap::new(),
            alias: HashMap::new(),
            redirect: HashMap::new(),
            hsts: Vec::new(),
            regex: Vec::new(),
            auth: HashMap::new(),
            error_url: HashMap::new(),
        }
    }
}

/// HTTP Basic authentication credentials for a single host.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthCredentialsConfig {
    pub user: String,
    pub pass: String,
}

/// A single regex routing rule with a target backend URL template.
///
/// Capture groups from the matched pattern are substituted into the
/// target URL via `{0}`, `{1}`, `{2}`, ... placeholders, where the
/// numeric index matches the group position (1-based, with `{0}`
/// reserved for the entire match).
#[derive(Debug, Clone, Deserialize)]
pub struct RegexRuleConfig {
    /// Regular expression matched against the full request URL,
    /// formatted as `scheme://authority/path[?query]`.
    pub pattern: String,

    /// Target backend URL, optionally containing `{N}` capture group
    /// placeholders that are replaced with the matched substrings.
    pub target: String,
}

/// Backend specification, accepting either a single URL or a list of
/// URLs to be load-balanced according to the configured strategy.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum BackendConfig {
    /// Single upstream backend URL.
    Single(String),
    /// Multiple upstream backend URLs, balanced according to the
    /// global strategy.
    Many(Vec<String>),
}

/// Load balancing strategy applied to multi-target backend pools.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BalancerStrategy {
    /// Pick backends sequentially in a round-robin fashion.
    #[default]
    RoundRobin,

    /// Pick the backend with the lowest in-flight request count,
    /// breaking ties in favor of the backend that was released
    /// least recently (longest idle time).
    Smart,
}

/// Loads configuration from a TOML file.
pub fn load_config(path: &Path) -> Result<Config, ConfigError> {
    let content = fs::read_to_string(path).map_err(ConfigError::Io)?;
    toml::from_str(&content).map_err(ConfigError::Parse)
}

/// Errors that can occur while loading configuration.
#[derive(Debug)]
pub enum ConfigError {
    /// An I/O error occurred reading the file.
    Io(std::io::Error),
    /// A parse error occurred deserializing TOML.
    Parse(toml::de::Error),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Io(error) => write!(f, "Config I/O error: {error}"),
            ConfigError::Parse(error) => write!(f, "Config parse error: {error}"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    8443
}

fn default_workers() -> usize {
    8
}

fn default_cert() -> String {
    "certs/server.cert.pem".to_string()
}

fn default_key() -> String {
    "certs/server.key.pem".to_string()
}

fn default_host_name() -> String {
    "default".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_minimal_config() {
        let toml = r#"
[proxy]
host = "0.0.0.0"
port = 443
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.proxy.host, "0.0.0.0");
        assert_eq!(config.proxy.port, 443);
        assert!(!config.proxy.trust_origin);
        assert_eq!(config.proxy.routing.default, "default");
        assert_eq!(config.proxy.routing.strategy, BalancerStrategy::RoundRobin);
    }

    #[test]
    fn test_parse_full_config() {
        let toml = r#"
[proxy]
host = "0.0.0.0"
port = 443
workers = 16
trust_origin = true

[proxy.tls]
cert = "my/cert.pem"
key = "my/key.pem"

[proxy.routing]
default = "default"
strategy = "round_robin"

[proxy.routing.hosts]
default = "http://127.0.0.1:9000"
"api.example.com" = ["http://10.0.0.1:8080", "http://10.0.0.2:8080"]

[proxy.routing.alias]
"www.example.com" = "example.com"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.proxy.host, "0.0.0.0");
        assert_eq!(config.proxy.port, 443);
        assert_eq!(config.proxy.workers, 16);
        assert!(config.proxy.trust_origin);
        assert_eq!(config.proxy.tls.cert, "my/cert.pem");
        assert_eq!(config.proxy.tls.key, "my/key.pem");
        assert_eq!(config.proxy.routing.hosts.len(), 2);
        assert_eq!(config.proxy.routing.alias.len(), 1);

        // Verify single backend
        match &config.proxy.routing.hosts["default"] {
            BackendConfig::Single(url) => {
                assert_eq!(url, "http://127.0.0.1:9000");
            }
            other => panic!("Expected Single backend, got {other:?}"),
        }

        // Verify multi backend
        match &config.proxy.routing.hosts["api.example.com"] {
            BackendConfig::Many(urls) => {
                assert_eq!(urls.len(), 2);
                assert_eq!(urls[0], "http://10.0.0.1:8080");
                assert_eq!(urls[1], "http://10.0.0.2:8080");
            }
            other => panic!("Expected Many backend, got {other:?}"),
        }

        // Verify alias entry
        assert_eq!(config.proxy.routing.alias["www.example.com"], "example.com");
    }

    #[test]
    fn test_parse_defaults() {
        let toml = r#"
[proxy]
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.proxy.host, "127.0.0.1");
        assert_eq!(config.proxy.port, 8443);
        assert_eq!(config.proxy.workers, 8);
        assert_eq!(config.proxy.tls.cert, "certs/server.cert.pem");
        assert_eq!(config.proxy.tls.key, "certs/server.key.pem");
        assert_eq!(config.proxy.routing.default, "default");
    }

    #[test]
    fn test_config_error_display_io() {
        let error = ConfigError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "file missing",
        ));
        assert!(error.to_string().starts_with("Config I/O error:"));
    }

    #[test]
    fn test_config_error_display_parse() {
        let toml_err = toml::from_str::<Config>("invalid toml {{{{").unwrap_err();
        let error = ConfigError::Parse(toml_err);
        assert!(error.to_string().starts_with("Config parse error:"));
    }

    #[test]
    fn test_load_config_success() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config.toml");
        std::fs::write(&config_path, "[proxy]\nhost = \"0.0.0.0\"\nport = 443\n").unwrap();

        let config = load_config(&config_path).unwrap();
        assert_eq!(config.proxy.host, "0.0.0.0");
        assert_eq!(config.proxy.port, 443);
    }

    #[test]
    fn test_load_config_file_not_found() {
        let result = load_config(Path::new("/nonexistent/config.toml"));
        assert!(result.is_err());
    }

    #[test]
    fn test_load_config_invalid_toml() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("bad.toml");
        std::fs::write(&config_path, "this is not valid {{{{ toml").unwrap();

        let result = load_config(&config_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_strategy_round_robin() {
        let toml = r#"
[proxy]

[proxy.routing]
strategy = "round_robin"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.proxy.routing.strategy, BalancerStrategy::RoundRobin);
    }

    #[test]
    fn test_parse_strategy_smart() {
        let toml = r#"
[proxy]

[proxy.routing]
strategy = "smart"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.proxy.routing.strategy, BalancerStrategy::Smart);
    }

    #[test]
    fn test_parse_redirect_and_hsts() {
        let toml = r#"
[proxy]

[proxy.routing]
hsts = ["example.com", "api.example.com"]

[proxy.routing.redirect]
"old.example.com" = "new.example.com"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.proxy.routing.hsts.len(), 2);
        assert_eq!(config.proxy.routing.hsts[0], "example.com");
        assert_eq!(
            config.proxy.routing.redirect["old.example.com"],
            "new.example.com"
        );
    }

    #[test]
    fn test_parse_auth_and_error_url() {
        let toml = r#"
[proxy]

[proxy.routing.auth]
"admin.example.com" = { user = "alice", pass = "s3cret" }

[proxy.routing.error_url]
"default" = "http://127.0.0.1:9000/oops"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let creds = &config.proxy.routing.auth["admin.example.com"];
        assert_eq!(creds.user, "alice");
        assert_eq!(creds.pass, "s3cret");
        assert_eq!(
            config.proxy.routing.error_url["default"],
            "http://127.0.0.1:9000/oops"
        );
    }

    #[test]
    fn test_parse_proxy_protocol_flag() {
        let toml = r#"
[proxy]
proxy_protocol = true
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert!(config.proxy.proxy_protocol);
    }

    #[test]
    fn test_parse_regex_rules() {
        let toml = r#"
[proxy]

[[proxy.routing.regex]]
pattern = "^https?://api\\..*/v1/(.*)$"
target = "http://api-v1-backend:3000/{1}"

[[proxy.routing.regex]]
pattern = "^.*/static/(.*)$"
target = "http://cdn-backend:3000/static/{1}"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.proxy.routing.regex.len(), 2);
        assert_eq!(
            config.proxy.routing.regex[0].pattern,
            "^https?://api\\..*/v1/(.*)$"
        );
        assert_eq!(
            config.proxy.routing.regex[0].target,
            "http://api-v1-backend:3000/{1}"
        );
    }
}
