// SPDX-License-Identifier: AGPL-3.0-only

//! Versioned native YAML configuration schema and semantic validation.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::address::TargetAddr;
use crate::group::{
    FallbackGroup, OutboundRegistry, OutboundTarget, SelectorGroup, UrlTestGroup,
    parse_http_probe_url,
};
use crate::http_outbound::{HttpAuth, HttpOutboundConfig};
use crate::reality::RealityConfig;
use crate::resolver::{
    DEFAULT_DNS_CACHE_SIZE, DEFAULT_DNS_MAX_TTL, DEFAULT_DNS_NEGATIVE_TTL, DEFAULT_DNS_TIMEOUT,
    DnsConfig, DnsConfigError,
};
use crate::rule::{Policy, Rule, RuleError, RuleSet};
use crate::ruleset::{
    CompiledRuleSet, DEFAULT_RULE_PROVIDER_INTERVAL, DEFAULT_RULE_PROVIDER_TIMEOUT,
    RuleProviderBehavior, RuleProviderEntry, RuleProviderFormat, RuleProviderRegistry,
    RuleProviderSource, load_local_rule_provider_file, parse_https_provider_url,
};
use crate::shadowsocks::{ShadowsocksCipher, ShadowsocksOutboundConfig};
use crate::socks5_outbound::{Socks5Auth, Socks5OutboundConfig};
use crate::transport_ws::WsTransportConfig;
use crate::vless::{VlessOutboundConfig, VlessUuid};

/// Supported native configuration schema version.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted configuration file size (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum permitted number of rules in a single configuration.
pub const MAX_RULES: usize = 10_000;

/// Maximum permitted YAML nesting depth.
pub const MAX_YAML_DEPTH: usize = 16;

/// Default mixed listener address.
pub const DEFAULT_MIXED_ADDR: &str = "127.0.0.1:18484";

/// Errors returned when loading or validating a configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("config exceeds maximum size of {MAX_CONFIG_FILE_BYTES} bytes (got {size} bytes)")]
    FileTooLarge { size: u64 },

    #[error("YAML alias/anchor syntax is prohibited for safety (line {line})")]
    ProhibitedYamlAlias { line: usize },

    #[error("YAML nesting depth exceeds maximum of {MAX_YAML_DEPTH}")]
    ExcessiveNesting,

    #[error("invalid YAML syntax or unknown field: {0}")]
    YamlParse(#[from] serde_yml::Error),

    #[error("unsupported schema_version {found} (expected {CURRENT_SCHEMA_VERSION})")]
    UnsupportedSchemaVersion { found: u32 },

    #[error("non-loopback bind address '{addr}' requires listeners.allow_lan: true")]
    NonLoopbackWithoutAllowLan { addr: SocketAddr },

    #[error("duplicate listener address configured: {addr}")]
    DuplicateListenerAddr { addr: SocketAddr },

    #[error("invalid timeout '{field}': must be greater than 0 seconds")]
    ZeroTimeout { field: &'static str },

    #[error("invalid limits.max_connections: must be greater than 0")]
    ZeroMaxConnections,

    #[error("invalid limits.max_udp_sessions: must be greater than 0")]
    ZeroMaxUdpSessions,

    #[error("rules count {count} exceeds maximum of {MAX_RULES}")]
    TooManyRules { count: usize },

    #[error("invalid rule at index {index}: {source}")]
    InvalidRule {
        index: usize,
        #[source]
        source: RuleError,
    },

    #[error("invalid ruleset: {0}")]
    InvalidRuleSet(#[from] RuleError),

    #[error("outbound name '{name}' is reserved for built-in policy")]
    ReservedOutboundName { name: String },

    #[error("invalid outbound '{name}': {reason}")]
    InvalidOutbound { name: String, reason: String },

    #[error("rule at index {index} references undefined outbound '{name}'")]
    UnknownOutboundReference { index: usize, name: String },

    #[error("invalid rule_provider '{name}': {reason}")]
    InvalidRuleProvider { name: String, reason: String },

    #[error("rule at index {index} references undefined rule_provider '{name}'")]
    UnknownRuleProviderReference { index: usize, name: String },

    #[error("invalid dns configuration: {0}")]
    InvalidDns(#[from] DnsConfigError),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    schema_version: u32,
    #[serde(default)]
    listeners: RawListenersConfig,
    #[serde(default)]
    timeouts: RawTimeoutsConfig,
    #[serde(default)]
    limits: RawLimitsConfig,
    #[serde(default)]
    logging: RawLoggingConfig,
    #[serde(default)]
    dns: Option<RawDnsConfig>,
    #[serde(default)]
    outbounds: BTreeMap<String, RawOutboundConfig>,
    #[serde(default)]
    rule_providers: BTreeMap<String, RawRuleProviderConfig>,
    rules: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum RawRuleProviderConfig {
    File {
        behavior: String,
        #[serde(default = "default_rule_provider_format")]
        format: String,
        path: String,
    },
    Http {
        behavior: String,
        #[serde(default = "default_rule_provider_format")]
        format: String,
        url: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default = "default_rule_provider_interval_secs")]
        interval_secs: u64,
        #[serde(default = "default_rule_provider_timeout_secs")]
        timeout_secs: u64,
        #[serde(default)]
        ca_cert: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
    },
}

fn default_rule_provider_format() -> String {
    "text".to_string()
}

fn default_rule_provider_interval_secs() -> u64 {
    DEFAULT_RULE_PROVIDER_INTERVAL.as_secs()
}

fn default_rule_provider_timeout_secs() -> u64 {
    DEFAULT_RULE_PROVIDER_TIMEOUT.as_secs()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDnsConfig {
    #[serde(default = "default_dns_enable")]
    enable: bool,
    #[serde(default = "default_dns_mode")]
    mode: String,
    #[serde(default)]
    nameservers: Vec<String>,
    #[serde(default)]
    fallback: Vec<String>,
    #[serde(default)]
    bootstrap: Vec<String>,
    #[serde(default = "default_dns_timeout_secs")]
    timeout_secs: u64,
    #[serde(default = "default_dns_cache_size")]
    cache_size: usize,
    #[serde(default)]
    min_ttl_secs: u64,
    #[serde(default = "default_dns_max_ttl_secs")]
    max_ttl_secs: u64,
    #[serde(default = "default_dns_negative_ttl_secs")]
    negative_ttl_secs: u64,
    #[serde(default = "default_dns_prefer_ipv4")]
    prefer_ipv4: bool,
    #[serde(default)]
    ca_cert: Option<String>,
    #[serde(default)]
    skip_cert_verify: bool,
    #[serde(default)]
    allow_tls12: bool,
}

fn default_dns_enable() -> bool {
    true
}
fn default_dns_mode() -> String {
    "real-ip".to_string()
}
fn default_dns_timeout_secs() -> u64 {
    DEFAULT_DNS_TIMEOUT.as_secs()
}
fn default_dns_cache_size() -> usize {
    DEFAULT_DNS_CACHE_SIZE
}
fn default_dns_max_ttl_secs() -> u64 {
    DEFAULT_DNS_MAX_TTL.as_secs()
}
fn default_dns_negative_ttl_secs() -> u64 {
    DEFAULT_DNS_NEGATIVE_TTL.as_secs()
}
fn default_dns_prefer_ipv4() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRealityConfig {
    public_key: String,
    #[serde(default)]
    short_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum RawTransportConfig {
    Ws {
        #[serde(default = "default_ws_path")]
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
}

fn default_ws_path() -> String {
    "/".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum RawOutboundConfig {
    Socks5 {
        server: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    Http {
        server: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    Trojan {
        server: String,
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        ca_cert: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default)]
        allow_tls12: bool,
        #[serde(default)]
        transport: Option<RawTransportConfig>,
    },
    Shadowsocks {
        server: String,
        cipher: String,
        password: String,
    },
    Vless {
        server: String,
        uuid: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        ca_cert: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default)]
        allow_tls12: bool,
        #[serde(default)]
        transport: Option<RawTransportConfig>,
        #[serde(default)]
        reality: Option<RawRealityConfig>,
    },
    Selector {
        outbounds: Vec<String>,
        #[serde(default)]
        selected: Option<String>,
    },
    UrlTest {
        outbounds: Vec<String>,
        #[serde(default = "default_health_check_url")]
        url: String,
        #[serde(default = "default_interval_secs")]
        interval_secs: u64,
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u64,
        #[serde(default = "default_tolerance_ms")]
        tolerance_ms: u64,
    },
    Fallback {
        outbounds: Vec<String>,
        #[serde(default = "default_health_check_url")]
        url: String,
        #[serde(default = "default_interval_secs")]
        interval_secs: u64,
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u64,
    },
}

fn default_health_check_url() -> String {
    crate::group::DEFAULT_HEALTH_CHECK_URL.to_string()
}

fn default_interval_secs() -> u64 {
    crate::group::DEFAULT_HEALTH_CHECK_INTERVAL.as_secs()
}

fn default_timeout_secs() -> u64 {
    crate::group::DEFAULT_HEALTH_CHECK_TIMEOUT.as_secs()
}

fn default_tolerance_ms() -> u64 {
    crate::group::DEFAULT_URL_TEST_TOLERANCE.as_millis() as u64
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawListenersConfig {
    mixed: Option<SocketAddr>,
    socks: Option<SocketAddr>,
    http: Option<SocketAddr>,
    #[serde(default)]
    allow_lan: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimeoutsConfig {
    #[serde(default = "default_handshake_secs")]
    handshake_secs: u64,
    #[serde(default = "default_connect_secs")]
    connect_secs: u64,
    #[serde(default = "default_idle_secs")]
    idle_secs: u64,
    #[serde(default = "default_udp_idle_secs")]
    udp_idle_secs: u64,
    #[serde(default = "default_drain_secs")]
    drain_secs: u64,
}

impl Default for RawTimeoutsConfig {
    fn default() -> Self {
        Self {
            handshake_secs: default_handshake_secs(),
            connect_secs: default_connect_secs(),
            idle_secs: default_idle_secs(),
            udp_idle_secs: default_udp_idle_secs(),
            drain_secs: default_drain_secs(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimitsConfig {
    #[serde(default = "default_max_connections")]
    max_connections: usize,
    #[serde(default = "default_max_udp_sessions")]
    max_udp_sessions: usize,
}

impl Default for RawLimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: default_max_connections(),
            max_udp_sessions: default_max_udp_sessions(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLoggingConfig {
    #[serde(default = "default_log_level")]
    level: String,
}

impl Default for RawLoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

fn default_handshake_secs() -> u64 {
    10
}
fn default_connect_secs() -> u64 {
    10
}
fn default_idle_secs() -> u64 {
    300
}
fn default_udp_idle_secs() -> u64 {
    crate::udp::DEFAULT_UDP_IDLE_TIMEOUT.as_secs()
}
fn default_drain_secs() -> u64 {
    5
}
fn default_max_connections() -> usize {
    1024
}
fn default_max_udp_sessions() -> usize {
    crate::udp::DEFAULT_MAX_UDP_SESSIONS
}
fn default_log_level() -> String {
    "info".to_string()
}

/// Validated listener configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenersConfig {
    pub mixed: Option<SocketAddr>,
    pub socks: Option<SocketAddr>,
    pub http: Option<SocketAddr>,
    pub allow_lan: bool,
}

/// Validated timeout configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeoutsConfig {
    pub handshake: Duration,
    pub connect: Duration,
    pub idle: Duration,
    pub udp_idle: Duration,
    pub drain: Duration,
}

/// Validated concurrency limit configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsConfig {
    pub max_connections: usize,
    pub max_udp_sessions: usize,
}

/// Validated logging configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggingConfig {
    pub level: String,
}

/// Fully parsed and semantically validated native configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub schema_version: u32,
    pub listeners: ListenersConfig,
    pub timeouts: TimeoutsConfig,
    pub limits: LimitsConfig,
    pub logging: LoggingConfig,
    pub dns: DnsConfig,
    pub outbounds: OutboundRegistry,
    pub rules: RuleSet,
}

impl Config {
    /// Loads and validates a YAML configuration from disk.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let meta = std::fs::metadata(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;

        if meta.len() > MAX_CONFIG_FILE_BYTES {
            return Err(ConfigError::FileTooLarge { size: meta.len() });
        }

        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;

        Self::from_yaml_str(&content)
    }

    /// Parses and semantically validates a YAML configuration string.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, ConfigError> {
        if yaml.len() as u64 > MAX_CONFIG_FILE_BYTES {
            return Err(ConfigError::FileTooLarge {
                size: yaml.len() as u64,
            });
        }

        // Pre-parse safety guard: inspect into generic Value first to enforce nesting depth
        // and reject anchors/aliases without executing any custom tags.
        check_yaml_aliases(yaml)?;
        let value: serde_yml::Value = serde_yml::from_str(yaml)?;
        check_yaml_depth(&value, 1)?;

        let raw: RawConfig = serde_yml::from_value(value)?;

        if raw.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchemaVersion {
                found: raw.schema_version,
            });
        }

        // Resolve default mixed listener when none of mixed/socks/http is specified.
        let mixed = if raw.listeners.mixed.is_none()
            && raw.listeners.socks.is_none()
            && raw.listeners.http.is_none()
        {
            Some(
                DEFAULT_MIXED_ADDR
                    .parse::<SocketAddr>()
                    .expect("default mixed addr is valid"),
            )
        } else {
            raw.listeners.mixed
        };

        let mut seen_addrs = HashSet::new();
        for addr in [mixed, raw.listeners.socks, raw.listeners.http]
            .into_iter()
            .flatten()
        {
            if !seen_addrs.insert(addr) {
                return Err(ConfigError::DuplicateListenerAddr { addr });
            }
            if !raw.listeners.allow_lan && !is_loopback_socket_addr(addr) {
                return Err(ConfigError::NonLoopbackWithoutAllowLan { addr });
            }
        }

        if raw.timeouts.handshake_secs == 0 {
            return Err(ConfigError::ZeroTimeout {
                field: "handshake_secs",
            });
        }
        if raw.timeouts.connect_secs == 0 {
            return Err(ConfigError::ZeroTimeout {
                field: "connect_secs",
            });
        }
        if raw.timeouts.idle_secs == 0 {
            return Err(ConfigError::ZeroTimeout { field: "idle_secs" });
        }
        if raw.timeouts.udp_idle_secs == 0 {
            return Err(ConfigError::ZeroTimeout {
                field: "udp_idle_secs",
            });
        }
        if raw.timeouts.drain_secs == 0 {
            return Err(ConfigError::ZeroTimeout {
                field: "drain_secs",
            });
        }

        if raw.limits.max_connections == 0 {
            return Err(ConfigError::ZeroMaxConnections);
        }
        if raw.limits.max_udp_sessions == 0 {
            return Err(ConfigError::ZeroMaxUdpSessions);
        }

        if raw.rules.len() > MAX_RULES {
            return Err(ConfigError::TooManyRules {
                count: raw.rules.len(),
            });
        }

        // 1. Pre-validate outbound names
        let all_outbound_names: HashSet<String> = raw.outbounds.keys().cloned().collect();
        for name in &all_outbound_names {
            if name.eq_ignore_ascii_case("DIRECT")
                || name.eq_ignore_ascii_case("REJECT")
                || name.eq_ignore_ascii_case("REJECT-DROP")
            {
                return Err(ConfigError::ReservedOutboundName { name: name.clone() });
            }
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(ConfigError::InvalidOutbound {
                    name: name.clone(),
                    reason: "outbound name must consist of ASCII alphanumeric, '-' or '_'"
                        .to_string(),
                });
            }
        }

        // 2. Validate outbound candidate references and build graph for cycle detection
        let mut group_graph: HashMap<String, Vec<String>> = HashMap::new();
        for (name, raw_out) in &raw.outbounds {
            let candidates = match raw_out {
                RawOutboundConfig::Socks5 { .. }
                | RawOutboundConfig::Http { .. }
                | RawOutboundConfig::Trojan { .. }
                | RawOutboundConfig::Shadowsocks { .. }
                | RawOutboundConfig::Vless { .. } => {
                    continue;
                }
                RawOutboundConfig::Selector { outbounds, .. }
                | RawOutboundConfig::UrlTest { outbounds, .. }
                | RawOutboundConfig::Fallback { outbounds, .. } => outbounds,
            };

            if candidates.is_empty() {
                return Err(ConfigError::InvalidOutbound {
                    name: name.clone(),
                    reason: "outbounds list cannot be empty".to_string(),
                });
            }

            let mut group_targets = Vec::new();
            for target in candidates {
                if target == name {
                    return Err(ConfigError::InvalidOutbound {
                        name: name.clone(),
                        reason: "group cannot reference itself".to_string(),
                    });
                }
                if target.eq_ignore_ascii_case("DIRECT")
                    || target.eq_ignore_ascii_case("REJECT")
                    || target.eq_ignore_ascii_case("REJECT-DROP")
                {
                    continue;
                }
                if !all_outbound_names.contains(target) {
                    return Err(ConfigError::InvalidOutbound {
                        name: name.clone(),
                        reason: format!("references undefined outbound '{target}'"),
                    });
                }
                group_targets.push(target.clone());
            }
            group_graph.insert(name.clone(), group_targets);
        }

        // 3. Detect cycles among outbound groups via DFS
        {
            fn dfs_cycle(
                node: &str,
                graph: &HashMap<String, Vec<String>>,
                visited: &mut HashSet<String>,
                on_stack: &mut HashSet<String>,
                path: &mut Vec<String>,
            ) -> Result<(), ConfigError> {
                visited.insert(node.to_string());
                on_stack.insert(node.to_string());
                path.push(node.to_string());

                if let Some(neighbors) = graph.get(node) {
                    for neighbor in neighbors {
                        if on_stack.contains(neighbor) {
                            path.push(neighbor.clone());
                            let cycle_str = path.join(" -> ");
                            return Err(ConfigError::InvalidOutbound {
                                name: node.to_string(),
                                reason: format!(
                                    "circular dependency detected in outbound groups: {cycle_str}"
                                ),
                            });
                        }
                        if !visited.contains(neighbor) {
                            dfs_cycle(neighbor, graph, visited, on_stack, path)?;
                        }
                    }
                }

                path.pop();
                on_stack.remove(node);
                Ok(())
            }

            let mut visited = HashSet::new();
            let mut on_stack = HashSet::new();
            let mut path = Vec::new();
            for group_name in group_graph.keys() {
                if !visited.contains(group_name) {
                    dfs_cycle(
                        group_name,
                        &group_graph,
                        &mut visited,
                        &mut on_stack,
                        &mut path,
                    )?;
                }
            }
        }

        // 4. Construct outbound registry entries
        let mut outbounds = OutboundRegistry::new();
        for (name, raw_out) in raw.outbounds {
            match raw_out {
                RawOutboundConfig::Socks5 {
                    server,
                    username,
                    password,
                } => {
                    let server_addr: TargetAddr =
                        server.parse().map_err(|e| ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason: format!("invalid server address '{server}': {e}"),
                        })?;
                    if server_addr.port == 0 {
                        return Err(ConfigError::InvalidOutbound {
                            name,
                            reason: "server port cannot be 0".to_string(),
                        });
                    }
                    let auth = match (username, password) {
                        (None, None) => Socks5Auth::None,
                        (Some(u), Some(p)) => {
                            if u.is_empty() || u.len() > 255 || p.is_empty() || p.len() > 255 {
                                return Err(ConfigError::InvalidOutbound {
                                    name,
                                    reason:
                                        "SOCKS5 username and password must each be 1..=255 bytes"
                                            .to_string(),
                                });
                            }
                            Socks5Auth::UsernamePassword {
                                username: u,
                                password: p,
                            }
                        }
                        _ => {
                            return Err(ConfigError::InvalidOutbound {
                                name,
                                reason: "username and password must both be specified together"
                                    .to_string(),
                            });
                        }
                    };
                    outbounds.insert(
                        name,
                        OutboundTarget::Socks5(Socks5OutboundConfig {
                            server: server_addr,
                            auth,
                        }),
                    );
                }
                RawOutboundConfig::Http {
                    server,
                    username,
                    password,
                } => {
                    let server_addr: TargetAddr =
                        server.parse().map_err(|e| ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason: format!("invalid server address '{server}': {e}"),
                        })?;
                    if server_addr.port == 0 {
                        return Err(ConfigError::InvalidOutbound {
                            name,
                            reason: "server port cannot be 0".to_string(),
                        });
                    }
                    let auth = match (username, password) {
                        (None, None) => HttpAuth::None,
                        (Some(u), Some(p)) => {
                            if u.is_empty() || p.is_empty() {
                                return Err(ConfigError::InvalidOutbound {
                                    name,
                                    reason: "HTTP proxy username and password cannot be empty"
                                        .to_string(),
                                });
                            }
                            if u.contains(':')
                                || u.contains('\r')
                                || u.contains('\n')
                                || p.contains('\r')
                                || p.contains('\n')
                            {
                                return Err(ConfigError::InvalidOutbound {
                                    name,
                                    reason: "HTTP proxy credentials cannot contain CR/LF (and username cannot contain ':')".to_string(),
                                });
                            }
                            HttpAuth::Basic {
                                username: u,
                                password: p,
                            }
                        }
                        _ => {
                            return Err(ConfigError::InvalidOutbound {
                                name,
                                reason: "username and password must both be specified together"
                                    .to_string(),
                            });
                        }
                    };
                    outbounds.insert(
                        name,
                        OutboundTarget::Http(HttpOutboundConfig {
                            server: server_addr,
                            auth,
                        }),
                    );
                }
                RawOutboundConfig::Trojan {
                    server,
                    password,
                    sni,
                    alpn,
                    ca_cert,
                    skip_cert_verify,
                    allow_tls12,
                    transport,
                } => {
                    let server_addr: TargetAddr =
                        server.parse().map_err(|e| ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason: format!("invalid server address '{server}': {e}"),
                        })?;
                    if server_addr.port == 0 {
                        return Err(ConfigError::InvalidOutbound {
                            name,
                            reason: "server port cannot be 0".to_string(),
                        });
                    }
                    if password.is_empty() {
                        return Err(ConfigError::InvalidOutbound {
                            name,
                            reason: "password cannot be empty".to_string(),
                        });
                    }
                    if let Some(ref s) = sni {
                        if s.is_empty() {
                            return Err(ConfigError::InvalidOutbound {
                                name,
                                reason: "sni cannot be empty if specified".to_string(),
                            });
                        }
                    }
                    let ws = match transport {
                        Some(RawTransportConfig::Ws {
                            path,
                            host,
                            headers,
                        }) => Some(WsTransportConfig::new(path, host, headers).map_err(
                            |reason| ConfigError::InvalidOutbound {
                                name: name.clone(),
                                reason,
                            },
                        )?),
                        None => None,
                    };
                    let (ca_cert_path, custom_ca_certs) = match ca_cert {
                        Some(path_str) => {
                            if path_str.is_empty() {
                                return Err(ConfigError::InvalidOutbound {
                                    name,
                                    reason: "ca_cert cannot be empty if specified".to_string(),
                                });
                            }
                            let p = std::path::PathBuf::from(&path_str);
                            let certs =
                                crate::trojan::load_ca_certs_from_file(&p).map_err(|e| {
                                    ConfigError::InvalidOutbound {
                                        name: name.clone(),
                                        reason: format!(
                                            "failed to load ca_cert '{}': {e}",
                                            p.display()
                                        ),
                                    }
                                })?;
                            (Some(p), certs)
                        }
                        None => (None, Vec::new()),
                    };
                    let alpn = if alpn.is_empty() {
                        if ws.is_some() {
                            vec!["http/1.1".to_string()]
                        } else {
                            vec!["h2".to_string(), "http/1.1".to_string()]
                        }
                    } else {
                        alpn
                    };
                    let sha224_hex = crate::trojan::sha224_hex_bytes(password.as_bytes());
                    let tls_config = crate::tls::build_tls_client_config_with_options(
                        &alpn,
                        skip_cert_verify,
                        allow_tls12,
                        &custom_ca_certs,
                    )
                    .map_err(|e| ConfigError::InvalidOutbound {
                        name: name.clone(),
                        reason: format!("failed to build TLS client configuration: {e}"),
                    })?;

                    outbounds.insert(
                        name,
                        OutboundTarget::Trojan(crate::trojan::TrojanOutboundConfig {
                            server: server_addr,
                            password,
                            sha224_hex,
                            sni,
                            alpn,
                            ca_cert: ca_cert_path,
                            skip_cert_verify,
                            allow_tls12,
                            ws,
                            tls_config,
                        }),
                    );
                }
                RawOutboundConfig::Shadowsocks {
                    server,
                    cipher,
                    password,
                } => {
                    let server_addr: TargetAddr =
                        server.parse().map_err(|e| ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason: format!("invalid server address '{server}': {e}"),
                        })?;
                    let parsed_cipher: ShadowsocksCipher =
                        cipher
                            .parse()
                            .map_err(|reason| ConfigError::InvalidOutbound {
                                name: name.clone(),
                                reason,
                            })?;
                    let cfg = ShadowsocksOutboundConfig::new(server_addr, parsed_cipher, &password)
                        .map_err(|reason| ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason,
                        })?;
                    outbounds.insert(name, OutboundTarget::Shadowsocks(cfg));
                }
                RawOutboundConfig::Vless {
                    server,
                    uuid,
                    sni,
                    alpn,
                    ca_cert,
                    skip_cert_verify,
                    allow_tls12,
                    transport,
                    reality,
                } => {
                    let server_addr: TargetAddr =
                        server.parse().map_err(|e| ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason: format!("invalid server address '{server}': {e}"),
                        })?;
                    if server_addr.port == 0 {
                        return Err(ConfigError::InvalidOutbound {
                            name,
                            reason: "server port cannot be 0".to_string(),
                        });
                    }
                    let parsed_uuid: VlessUuid =
                        uuid.parse()
                            .map_err(|reason| ConfigError::InvalidOutbound {
                                name: name.clone(),
                                reason,
                            })?;
                    if let Some(ref s) = sni {
                        if s.is_empty() {
                            return Err(ConfigError::InvalidOutbound {
                                name,
                                reason: "sni cannot be empty if specified".to_string(),
                            });
                        }
                    }
                    let parsed_reality = match reality {
                        Some(raw_r) => {
                            if sni.is_none() {
                                return Err(ConfigError::InvalidOutbound {
                                    name,
                                    reason: "VLESS REALITY requires an explicit 'sni' field"
                                        .to_string(),
                                });
                            }
                            if ca_cert.is_some() || skip_cert_verify || allow_tls12 {
                                return Err(ConfigError::InvalidOutbound {
                                    name,
                                    reason: "VLESS REALITY cannot be combined with ca_cert, skip_cert_verify, or allow_tls12".to_string(),
                                });
                            }
                            Some(
                                RealityConfig::parse(&raw_r.public_key, raw_r.short_id.as_deref())
                                    .map_err(|reason| ConfigError::InvalidOutbound {
                                        name: name.clone(),
                                        reason,
                                    })?,
                            )
                        }
                        None => None,
                    };
                    let ws = match transport {
                        Some(RawTransportConfig::Ws {
                            path,
                            host,
                            headers,
                        }) => Some(WsTransportConfig::new(path, host, headers).map_err(
                            |reason| ConfigError::InvalidOutbound {
                                name: name.clone(),
                                reason,
                            },
                        )?),
                        None => None,
                    };
                    let (ca_cert_path, custom_ca_certs) = match ca_cert {
                        Some(path_str) => {
                            if path_str.is_empty() {
                                return Err(ConfigError::InvalidOutbound {
                                    name,
                                    reason: "ca_cert cannot be empty if specified".to_string(),
                                });
                            }
                            let p = std::path::PathBuf::from(&path_str);
                            let certs =
                                crate::trojan::load_ca_certs_from_file(&p).map_err(|e| {
                                    ConfigError::InvalidOutbound {
                                        name: name.clone(),
                                        reason: format!(
                                            "failed to load ca_cert '{}': {e}",
                                            p.display()
                                        ),
                                    }
                                })?;
                            (Some(p), certs)
                        }
                        None => (None, Vec::new()),
                    };
                    let alpn = if alpn.is_empty() {
                        if ws.is_some() {
                            vec!["http/1.1".to_string()]
                        } else {
                            vec!["h2".to_string(), "http/1.1".to_string()]
                        }
                    } else {
                        alpn
                    };
                    let tls_config = crate::tls::build_tls_client_config_with_options(
                        &alpn,
                        skip_cert_verify,
                        allow_tls12,
                        &custom_ca_certs,
                    )
                    .map_err(|e| ConfigError::InvalidOutbound {
                        name: name.clone(),
                        reason: format!("failed to build TLS client configuration: {e}"),
                    })?;

                    outbounds.insert(
                        name,
                        OutboundTarget::Vless(VlessOutboundConfig {
                            server: server_addr,
                            uuid: parsed_uuid,
                            sni,
                            alpn,
                            ca_cert: ca_cert_path,
                            skip_cert_verify,
                            allow_tls12,
                            ws,
                            reality: parsed_reality,
                            tls_config,
                        }),
                    );
                }
                RawOutboundConfig::Selector {
                    outbounds: candidates,
                    selected,
                } => {
                    if let Some(ref sel) = selected {
                        if !candidates.contains(sel) {
                            return Err(ConfigError::InvalidOutbound {
                                name: name.clone(),
                                reason: format!(
                                    "selected outbound '{sel}' is not present in outbounds list"
                                ),
                            });
                        }
                    }
                    let group = SelectorGroup::new(name.clone(), candidates, selected);
                    outbounds.insert(name, OutboundTarget::Selector(std::sync::Arc::new(group)));
                }
                RawOutboundConfig::UrlTest {
                    outbounds: candidates,
                    url,
                    interval_secs,
                    timeout_secs,
                    tolerance_ms,
                } => {
                    if interval_secs == 0 {
                        return Err(ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason: "interval_secs must be greater than 0".to_string(),
                        });
                    }
                    if timeout_secs == 0 {
                        return Err(ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason: "timeout_secs must be greater than 0".to_string(),
                        });
                    }
                    parse_http_probe_url(&url).map_err(|e| ConfigError::InvalidOutbound {
                        name: name.clone(),
                        reason: format!("invalid health check url: {e}"),
                    })?;
                    let group = UrlTestGroup::new(
                        name.clone(),
                        candidates,
                        url,
                        Duration::from_secs(interval_secs),
                        Duration::from_secs(timeout_secs),
                        Duration::from_millis(tolerance_ms),
                    );
                    outbounds.insert(name, OutboundTarget::UrlTest(std::sync::Arc::new(group)));
                }
                RawOutboundConfig::Fallback {
                    outbounds: candidates,
                    url,
                    interval_secs,
                    timeout_secs,
                } => {
                    if interval_secs == 0 {
                        return Err(ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason: "interval_secs must be greater than 0".to_string(),
                        });
                    }
                    if timeout_secs == 0 {
                        return Err(ConfigError::InvalidOutbound {
                            name: name.clone(),
                            reason: "timeout_secs must be greater than 0".to_string(),
                        });
                    }
                    parse_http_probe_url(&url).map_err(|e| ConfigError::InvalidOutbound {
                        name: name.clone(),
                        reason: format!("invalid health check url: {e}"),
                    })?;
                    let group = FallbackGroup::new(
                        name.clone(),
                        candidates,
                        url,
                        Duration::from_secs(interval_secs),
                        Duration::from_secs(timeout_secs),
                    );
                    outbounds.insert(name, OutboundTarget::Fallback(std::sync::Arc::new(group)));
                }
            }
        }

        // 5. Build and validate rule_providers
        let mut rule_providers = RuleProviderRegistry::new();
        for (pname, raw_rp) in raw.rule_providers {
            if pname.is_empty()
                || !pname
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(ConfigError::InvalidRuleProvider {
                    name: pname,
                    reason: "rule_provider name must consist of ASCII alphanumeric, '-' or '_'"
                        .to_string(),
                });
            }
            let parse_behavior = |b: &str| -> Result<RuleProviderBehavior, ConfigError> {
                match b.trim().to_ascii_lowercase().as_str() {
                    "domain" => Ok(RuleProviderBehavior::Domain),
                    "ipcidr" => Ok(RuleProviderBehavior::IpCidr),
                    "classical" => Ok(RuleProviderBehavior::Classical),
                    other => Err(ConfigError::InvalidRuleProvider {
                        name: pname.clone(),
                        reason: format!(
                            "unsupported behavior '{other}' (expected domain, ipcidr, or classical)"
                        ),
                    }),
                }
            };
            let parse_format = |f: &str| -> Result<RuleProviderFormat, ConfigError> {
                match f.trim().to_ascii_lowercase().as_str() {
                    "text" => Ok(RuleProviderFormat::Text),
                    "yaml" => Ok(RuleProviderFormat::Yaml),
                    other => Err(ConfigError::InvalidRuleProvider {
                        name: pname.clone(),
                        reason: format!("unsupported format '{other}' (expected text or yaml)"),
                    }),
                }
            };

            match raw_rp {
                RawRuleProviderConfig::File {
                    behavior,
                    format,
                    path,
                } => {
                    let beh = parse_behavior(&behavior)?;
                    let fmt = parse_format(&format)?;
                    if path.is_empty() {
                        return Err(ConfigError::InvalidRuleProvider {
                            name: pname,
                            reason: "path cannot be empty".to_string(),
                        });
                    }
                    let path_buf = PathBuf::from(&path);
                    let compiled =
                        load_local_rule_provider_file(&path_buf, beh, fmt).map_err(|reason| {
                            ConfigError::InvalidRuleProvider {
                                name: pname.clone(),
                                reason,
                            }
                        })?;
                    rule_providers.insert(RuleProviderEntry::new(
                        pname,
                        beh,
                        fmt,
                        RuleProviderSource::File { path: path_buf },
                        compiled,
                    ));
                }
                RawRuleProviderConfig::Http {
                    behavior,
                    format,
                    url,
                    path,
                    interval_secs,
                    timeout_secs,
                    ca_cert,
                    skip_cert_verify,
                } => {
                    let beh = parse_behavior(&behavior)?;
                    let fmt = parse_format(&format)?;
                    parse_https_provider_url(&url).map_err(|reason| {
                        ConfigError::InvalidRuleProvider {
                            name: pname.clone(),
                            reason,
                        }
                    })?;
                    if interval_secs == 0 || timeout_secs == 0 {
                        return Err(ConfigError::InvalidRuleProvider {
                            name: pname,
                            reason: "interval_secs and timeout_secs must be greater than 0"
                                .to_string(),
                        });
                    }
                    let custom_ca_certs = match ca_cert {
                        Some(p_str) => {
                            if p_str.is_empty() {
                                return Err(ConfigError::InvalidRuleProvider {
                                    name: pname,
                                    reason: "ca_cert cannot be empty if specified".to_string(),
                                });
                            }
                            let p = PathBuf::from(&p_str);
                            crate::trojan::load_ca_certs_from_file(&p).map_err(|e| {
                                ConfigError::InvalidRuleProvider {
                                    name: pname.clone(),
                                    reason: format!(
                                        "failed to load ca_cert '{}': {e}",
                                        p.display()
                                    ),
                                }
                            })?
                        }
                        None => Vec::new(),
                    };
                    let tls_config = crate::tls::build_tls_client_config_with_options(
                        &["http/1.1".to_string()],
                        skip_cert_verify,
                        false,
                        &custom_ca_certs,
                    )
                    .map_err(|e| ConfigError::InvalidRuleProvider {
                        name: pname.clone(),
                        reason: format!("failed to build TLS config: {e}"),
                    })?;
                    let cache_path = path.filter(|s| !s.is_empty()).map(PathBuf::from);
                    let initial = match &cache_path {
                        Some(cp) if cp.is_file() => {
                            load_local_rule_provider_file(cp, beh, fmt).unwrap_or_default()
                        }
                        _ => CompiledRuleSet::default(),
                    };
                    rule_providers.insert(RuleProviderEntry::new(
                        pname,
                        beh,
                        fmt,
                        RuleProviderSource::Http {
                            url,
                            cache_path,
                            interval: Duration::from_secs(interval_secs),
                            timeout: Duration::from_secs(timeout_secs),
                            tls_config,
                        },
                        initial,
                    ));
                }
            }
        }
        let rule_providers = std::sync::Arc::new(rule_providers);

        let mut parsed_rules = Vec::with_capacity(raw.rules.len());
        for (index, line) in raw.rules.iter().enumerate() {
            let rule =
                Rule::parse(line).map_err(|source| ConfigError::InvalidRule { index, source })?;
            if let Policy::Outbound(ref out_name) = *rule.policy() {
                if !outbounds.contains(out_name) {
                    return Err(ConfigError::UnknownOutboundReference {
                        index,
                        name: out_name.clone(),
                    });
                }
            }
            let mut ref_providers = Vec::new();
            rule.referenced_providers(&mut ref_providers);
            for prov in ref_providers {
                if !rule_providers.contains(&prov) {
                    return Err(ConfigError::UnknownRuleProviderReference { index, name: prov });
                }
            }
            parsed_rules.push(rule);
        }
        let rules = RuleSet::with_providers(parsed_rules, rule_providers)?;

        let dns = match raw.dns {
            Some(raw_dns) => DnsConfig::build_with_tls_options(
                raw_dns.enable,
                &raw_dns.mode,
                &raw_dns.nameservers,
                &raw_dns.fallback,
                &raw_dns.bootstrap,
                raw_dns.timeout_secs,
                raw_dns.cache_size,
                raw_dns.min_ttl_secs,
                raw_dns.max_ttl_secs,
                raw_dns.negative_ttl_secs,
                raw_dns.prefer_ipv4,
                raw_dns.ca_cert.map(PathBuf::from),
                raw_dns.skip_cert_verify,
                raw_dns.allow_tls12,
            )?,
            None => DnsConfig::default(),
        };

        Ok(Self {
            schema_version: raw.schema_version,
            listeners: ListenersConfig {
                mixed,
                socks: raw.listeners.socks,
                http: raw.listeners.http,
                allow_lan: raw.listeners.allow_lan,
            },
            timeouts: TimeoutsConfig {
                handshake: Duration::from_secs(raw.timeouts.handshake_secs),
                connect: Duration::from_secs(raw.timeouts.connect_secs),
                idle: Duration::from_secs(raw.timeouts.idle_secs),
                udp_idle: Duration::from_secs(raw.timeouts.udp_idle_secs),
                drain: Duration::from_secs(raw.timeouts.drain_secs),
            },
            limits: LimitsConfig {
                max_connections: raw.limits.max_connections,
                max_udp_sessions: raw.limits.max_udp_sessions,
            },
            logging: LoggingConfig {
                level: raw.logging.level,
            },
            dns,
            outbounds,
            rules,
        })
    }
}

/// Returns `true` if `addr` is a loopback address (IPv4 `127.0.0.0/8`, IPv6 `::1`,
/// or IPv4-mapped IPv6 `::ffff:127.0.0.0/8`).
pub fn is_loopback_socket_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Scans unquoted YAML tokens for `&anchor` / `*alias` markers to prevent billion-laughs
/// alias expansion attacks.
fn check_yaml_aliases(yaml: &str) -> Result<(), ConfigError> {
    for (idx, line) in yaml.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if in_double {
                if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_double = false;
                }
                i += 1;
                continue;
            }
            if in_single {
                if b == b'\'' {
                    in_single = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'#' => break,
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'&' | b'*' => {
                    let prev_ok =
                        i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b':';
                    let next_ok = i + 1 < bytes.len() && !bytes[i + 1].is_ascii_whitespace();
                    if prev_ok && next_ok {
                        return Err(ConfigError::ProhibitedYamlAlias { line: idx + 1 });
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    Ok(())
}

fn check_yaml_depth(value: &serde_yml::Value, depth: usize) -> Result<(), ConfigError> {
    if depth > MAX_YAML_DEPTH {
        return Err(ConfigError::ExcessiveNesting);
    }
    match value {
        serde_yml::Value::Sequence(seq) => {
            for item in seq {
                check_yaml_depth(item, depth + 1)?;
            }
        }
        serde_yml::Value::Mapping(map) => {
            for (_, v) in map {
                check_yaml_depth(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::ResolvedOutbound;

    #[test]
    fn test_valid_minimal_config_uses_safe_defaults() {
        let yaml = r#"
schema_version: 1
rules:
  - DOMAIN,ads.example.com,REJECT
  - MATCH,DIRECT
"#;
        let cfg = Config::from_yaml_str(yaml).unwrap();
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(
            cfg.listeners.mixed,
            Some("127.0.0.1:18484".parse().unwrap())
        );
        assert!(!cfg.listeners.allow_lan);
        assert_eq!(cfg.timeouts.handshake, Duration::from_secs(10));
        assert_eq!(cfg.timeouts.connect, Duration::from_secs(10));
        assert_eq!(cfg.timeouts.idle, Duration::from_secs(300));
        assert_eq!(cfg.timeouts.drain, Duration::from_secs(5));
        assert_eq!(cfg.limits.max_connections, 1024);
        assert_eq!(cfg.logging.level, "info");
        assert_eq!(cfg.rules.rules().len(), 2);
    }

    #[test]
    fn test_unknown_field_is_rejected_never_silently_ignored() {
        let yaml = r#"
schema_version: 1
unknown_top_level: true
rules:
  - MATCH,DIRECT
"#;
        let err = Config::from_yaml_str(yaml).unwrap_err();
        assert!(matches!(err, ConfigError::YamlParse(_)));
    }

    #[test]
    fn test_unsupported_schema_version_is_rejected() {
        let yaml = r#"
schema_version: 99
rules:
  - MATCH,DIRECT
"#;
        let err = Config::from_yaml_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::UnsupportedSchemaVersion { found: 99 }
        ));
    }

    #[test]
    fn test_non_loopback_listener_requires_allow_lan() {
        let yaml = r#"
schema_version: 1
listeners:
  mixed: 0.0.0.0:18484
rules:
  - MATCH,DIRECT
"#;
        let err = Config::from_yaml_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::NonLoopbackWithoutAllowLan { .. }
        ));
    }

    #[test]
    fn test_duplicate_listener_addr_is_rejected() {
        let yaml = r#"
schema_version: 1
listeners:
  mixed: 127.0.0.1:18484
  socks: 127.0.0.1:18484
rules:
  - MATCH,DIRECT
"#;
        let err = Config::from_yaml_str(yaml).unwrap_err();
        assert!(matches!(err, ConfigError::DuplicateListenerAddr { .. }));
    }

    #[test]
    fn test_yaml_alias_is_prohibited() {
        let yaml = r#"
schema_version: 1
logging:
  level: &lvl info
rules:
  - MATCH,DIRECT
"#;
        let err = Config::from_yaml_str(yaml).unwrap_err();
        assert!(matches!(err, ConfigError::ProhibitedYamlAlias { .. }));
    }

    #[test]
    fn test_missing_final_match_rule_is_rejected() {
        let yaml = r#"
schema_version: 1
rules:
  - DOMAIN,example.com,REJECT
"#;
        let err = Config::from_yaml_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidRuleSet(RuleError::MissingFinalMatch)
        ));
    }

    #[test]
    fn test_socks5_outbound_config_and_reference_validation() {
        let yaml = r#"
schema_version: 1
outbounds:
  upstream:
    type: socks5
    server: 192.0.2.1:1080
    username: demo-user
    password: demo-password
rules:
  - DOMAIN-SUFFIX,example.com,upstream
  - MATCH,DIRECT
"#;
        let cfg = Config::from_yaml_str(yaml).unwrap();
        assert!(cfg.outbounds.contains("upstream"));

        let dangling = r#"
schema_version: 1
rules:
  - DOMAIN,example.com,missing-node
  - MATCH,DIRECT
"#;
        assert!(matches!(
            Config::from_yaml_str(dangling).unwrap_err(),
            ConfigError::UnknownOutboundReference { index: 0, .. }
        ));

        let reserved = r#"
schema_version: 1
outbounds:
  DIRECT:
    type: socks5
    server: 192.0.2.1:1080
rules:
  - MATCH,DIRECT
"#;
        assert!(matches!(
            Config::from_yaml_str(reserved).unwrap_err(),
            ConfigError::ReservedOutboundName { .. }
        ));

        let partial_auth = r#"
schema_version: 1
outbounds:
  upstream:
    type: socks5
    server: 192.0.2.1:1080
    username: only-user
rules:
  - MATCH,upstream
"#;
        assert!(matches!(
            Config::from_yaml_str(partial_auth).unwrap_err(),
            ConfigError::InvalidOutbound { .. }
        ));
    }

    #[test]
    fn test_outbound_groups_config_validation_and_resolution() {
        let valid_groups = r#"
schema_version: 1
outbounds:
  node_a:
    type: socks5
    server: 192.0.2.1:1080
  node_b:
    type: socks5
    server: 192.0.2.2:1080
  auto_test:
    type: url-test
    outbounds:
      - node_a
      - node_b
    url: http://cp.cloudflare.com/generate_204
    interval_secs: 180
    timeout_secs: 4
    tolerance_ms: 40
  fallback_group:
    type: fallback
    outbounds:
      - auto_test
      - DIRECT
  proxy_selector:
    type: selector
    outbounds:
      - fallback_group
      - node_a
      - DIRECT
    selected: fallback_group
rules:
  - MATCH,proxy_selector
"#;
        let cfg = Config::from_yaml_str(valid_groups).unwrap();
        assert!(cfg.outbounds.contains("proxy_selector"));
        assert!(cfg.outbounds.contains("fallback_group"));
        assert!(cfg.outbounds.contains("auto_test"));

        // Test resolution chain
        let (leaf, chain) = cfg.outbounds.resolve_with_chain("proxy_selector").unwrap();
        assert_eq!(chain[0], "proxy_selector");
        assert_eq!(chain[1], "fallback_group");
        assert_eq!(chain[2], "auto_test");
        assert_eq!(chain[3], "node_a");
        assert!(matches!(leaf, crate::group::ResolvedOutbound::Socks5(_)));

        // Test circular dependency rejection
        let circular = r#"
schema_version: 1
outbounds:
  group1:
    type: selector
    outbounds: [group2]
  group2:
    type: fallback
    outbounds: [group1]
rules:
  - MATCH,group1
"#;
        let err = Config::from_yaml_str(circular).unwrap_err();
        match err {
            ConfigError::InvalidOutbound { reason, .. } => {
                assert!(reason.contains("circular dependency detected"));
            }
            other => panic!("expected circular dependency error, got {other:?}"),
        }

        // Test self-reference rejection
        let self_ref = r#"
schema_version: 1
outbounds:
  self_loop:
    type: selector
    outbounds: [self_loop]
rules:
  - MATCH,self_loop
"#;
        let err = Config::from_yaml_str(self_ref).unwrap_err();
        match err {
            ConfigError::InvalidOutbound { reason, .. } => {
                assert!(reason.contains("group cannot reference itself"));
            }
            other => panic!("expected self-reference error, got {other:?}"),
        }

        // Test invalid selector 'selected' target
        let invalid_sel = r#"
schema_version: 1
outbounds:
  node:
    type: socks5
    server: 192.0.2.1:1080
  my_sel:
    type: selector
    outbounds: [node]
    selected: non_existent
rules:
  - MATCH,my_sel
"#;
        let err = Config::from_yaml_str(invalid_sel).unwrap_err();
        match err {
            ConfigError::InvalidOutbound { reason, .. } => {
                assert!(reason.contains("not present in outbounds list"));
            }
            other => panic!("expected selected not in list error, got {other:?}"),
        }
    }

    #[test]
    fn test_trojan_config_validation() {
        let valid = r#"
schema_version: 1
outbounds:
  trojan_node:
    type: trojan
    server: trojan.example.com:443
    password: my-trojan-password
    sni: custom.sni.example.com
    alpn: [h2]
    skip_cert_verify: true
rules:
  - MATCH,trojan_node
"#;
        let cfg = Config::from_yaml_str(valid).unwrap();
        match cfg.outbounds.get("trojan_node").unwrap() {
            OutboundTarget::Trojan(trojan) => {
                assert_eq!(trojan.server.to_string(), "trojan.example.com:443");
                assert_eq!(trojan.password, "my-trojan-password");
                assert_eq!(
                    trojan.sha224_hex,
                    crate::trojan::sha224_hex_bytes(b"my-trojan-password")
                );
                assert_eq!(trojan.sni.as_deref(), Some("custom.sni.example.com"));
                assert_eq!(trojan.alpn, vec!["h2".to_string()]);
                assert!(trojan.skip_cert_verify);
            }
            other => panic!("expected OutboundTarget::Trojan, got {other:?}"),
        }

        // Test default ALPN
        let default_alpn = r#"
schema_version: 1
outbounds:
  trojan_node:
    type: trojan
    server: 192.0.2.1:443
    password: secret
rules:
  - MATCH,trojan_node
"#;
        let cfg = Config::from_yaml_str(default_alpn).unwrap();
        match cfg.outbounds.get("trojan_node").unwrap() {
            OutboundTarget::Trojan(trojan) => {
                assert_eq!(trojan.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
                assert!(!trojan.skip_cert_verify);
                assert_eq!(trojan.sni, None);
            }
            other => panic!("expected OutboundTarget::Trojan, got {other:?}"),
        }

        // Empty password rejection
        let empty_pw = r#"
schema_version: 1
outbounds:
  trojan_node:
    type: trojan
    server: 192.0.2.1:443
    password: ""
rules:
  - MATCH,trojan_node
"#;
        let err = Config::from_yaml_str(empty_pw).unwrap_err();
        match err {
            ConfigError::InvalidOutbound { reason, .. } => {
                assert!(reason.contains("password cannot be empty"));
            }
            other => panic!("expected password cannot be empty, got {other:?}"),
        }

        // Port 0 rejection
        let port_0 = r#"
schema_version: 1
outbounds:
  trojan_node:
    type: trojan
    server: 192.0.2.1:0
    password: test
rules:
  - MATCH,trojan_node
"#;
        let err = Config::from_yaml_str(port_0).unwrap_err();
        match err {
            ConfigError::InvalidOutbound { reason, .. } => {
                assert!(reason.contains("server port cannot be 0"));
            }
            other => panic!("expected port 0 error, got {other:?}"),
        }

        // Empty SNI rejection
        let empty_sni = r#"
schema_version: 1
outbounds:
  trojan_node:
    type: trojan
    server: 192.0.2.1:443
    password: test
    sni: ""
rules:
  - MATCH,trojan_node
"#;
        let err = Config::from_yaml_str(empty_sni).unwrap_err();
        match err {
            ConfigError::InvalidOutbound { reason, .. } => {
                assert!(reason.contains("sni cannot be empty"));
            }
            other => panic!("expected empty sni error, got {other:?}"),
        }

        // Group referencing trojan node
        let group_ref = r#"
schema_version: 1
outbounds:
  trojan1:
    type: trojan
    server: 192.0.2.1:443
    password: test
  my_group:
    type: selector
    outbounds: [trojan1]
rules:
  - MATCH,my_group
"#;
        let cfg = Config::from_yaml_str(group_ref).unwrap();
        let (resolved, chain) = cfg.outbounds.resolve_with_chain("my_group").unwrap();
        assert_eq!(chain, vec!["my_group", "trojan1"]);
        match resolved {
            ResolvedOutbound::Trojan(t) => {
                assert_eq!(t.server.to_string(), "192.0.2.1:443");
            }
            other => panic!("expected ResolvedOutbound::Trojan, got {other:?}"),
        }

        // Empty or nonexistent ca_cert rejected
        let empty_ca = r#"
schema_version: 1
outbounds:
  trojan_node:
    type: trojan
    server: 192.0.2.1:443
    password: test
    ca_cert: ""
rules:
  - MATCH,trojan_node
"#;
        let err = Config::from_yaml_str(empty_ca).unwrap_err();
        match err {
            ConfigError::InvalidOutbound { reason, .. } => {
                assert!(reason.contains("ca_cert cannot be empty"));
            }
            other => panic!("expected empty ca_cert error, got {other:?}"),
        }

        let missing_ca = r#"
schema_version: 1
outbounds:
  trojan_node:
    type: trojan
    server: 192.0.2.1:443
    password: test
    ca_cert: /nonexistent/path/to/ca.pem
rules:
  - MATCH,trojan_node
"#;
        let err = Config::from_yaml_str(missing_ca).unwrap_err();
        match err {
            ConfigError::InvalidOutbound { reason, .. } => {
                assert!(reason.contains("failed to load ca_cert"));
            }
            other => panic!("expected missing ca_cert error, got {other:?}"),
        }
    }

    #[test]
    fn test_udp_timeouts_and_limits_validation() {
        let valid_yaml = r#"
schema_version: 1
timeouts:
  udp_idle_secs: 90
limits:
  max_udp_sessions: 2048
rules:
  - MATCH,DIRECT
"#;
        let cfg = Config::from_yaml_str(valid_yaml).unwrap();
        assert_eq!(cfg.timeouts.udp_idle, Duration::from_secs(90));
        assert_eq!(cfg.limits.max_udp_sessions, 2048);

        let zero_udp_idle = r#"
schema_version: 1
timeouts:
  udp_idle_secs: 0
rules:
  - MATCH,DIRECT
"#;
        assert!(matches!(
            Config::from_yaml_str(zero_udp_idle),
            Err(ConfigError::ZeroTimeout {
                field: "udp_idle_secs"
            })
        ));

        let zero_udp_sessions = r#"
schema_version: 1
limits:
  max_udp_sessions: 0
rules:
  - MATCH,DIRECT
"#;
        assert!(matches!(
            Config::from_yaml_str(zero_udp_sessions),
            Err(ConfigError::ZeroMaxUdpSessions)
        ));
    }

    #[test]
    fn test_shadowsocks_outbound_config_validation() {
        let valid_yaml = r#"
schema_version: 1
outbounds:
  ss_aead:
    type: shadowsocks
    server: 192.0.2.1:8388
    cipher: aes-256-gcm
    password: dummy-ss-password
  ss_2022:
    type: shadowsocks
    server: 192.0.2.2:8388
    cipher: 2022-blake3-aes-128-gcm
    password: AAAAAAAAAAAAAAAAAAAAAA==
rules:
  - DOMAIN-SUFFIX,example.com,ss_aead
  - MATCH,ss_2022
"#;
        let cfg = Config::from_yaml_str(valid_yaml).unwrap();
        match cfg.outbounds.resolve("ss_aead").unwrap() {
            ResolvedOutbound::Shadowsocks(ss) => {
                assert_eq!(ss.cipher, ShadowsocksCipher::Aes256Gcm);
            }
            other => panic!("expected Shadowsocks outbound, got {other:?}"),
        }
        match cfg.outbounds.resolve("ss_2022").unwrap() {
            ResolvedOutbound::Shadowsocks(ss) => {
                assert_eq!(ss.cipher, ShadowsocksCipher::Blake3Aes128Gcm2022);
            }
            other => panic!("expected Shadowsocks 2022 outbound, got {other:?}"),
        }

        for weak in ["rc4-md5", "aes-256-cfb", "aes-128-ctr", "none"] {
            let weak_yaml = format!(
                "schema_version: 1\noutbounds:\n  ss_bad:\n    type: shadowsocks\n    server: 192.0.2.1:8388\n    cipher: {weak}\n    password: dummy\nrules:\n  - MATCH,ss_bad\n"
            );
            let err = Config::from_yaml_str(&weak_yaml).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidOutbound { .. }),
                "expected weak cipher {weak} to fail validation, got {err:?}"
            );
        }
    }
}
