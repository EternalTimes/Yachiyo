// SPDX-License-Identifier: AGPL-3.0-only

//! Independent DNS resolver supporting plain UDP/TCP DNS, DNS-over-TLS (DoT),
//! DNS-over-HTTPS (DoH), isolated bootstrap resolution, bounded TTL/negative caching,
//! and explicit fallback rules.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tracing::debug;

use crate::address::{TargetAddr, TargetHost};
use crate::tls::build_tls_client_config_with_options;
use crate::trojan::load_ca_certs_from_file;

/// Maximum DNS message payload size in bytes (64 KiB - 1).
pub const MAX_DNS_MESSAGE_BYTES: usize = 65_535;
/// Maximum HTTP header block accepted from a DoH server.
pub const MAX_DOH_HEADER_BYTES: usize = 16 * 1024;
/// Default DNS query timeout (5 seconds).
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// Default maximum cached DNS records.
pub const DEFAULT_DNS_CACHE_SIZE: usize = 4096;
/// Default maximum positive TTL clamp (24 hours).
pub const DEFAULT_DNS_MAX_TTL: Duration = Duration::from_secs(86_400);
/// Default negative cache TTL (60 seconds).
pub const DEFAULT_DNS_NEGATIVE_TTL: Duration = Duration::from_secs(60);

const DEFAULT_DNS_PORT: u16 = 53;
const DEFAULT_DOT_PORT: u16 = 853;
const DEFAULT_DOH_PORT: u16 = 443;
const MAX_DNS_COMPRESSION_HOPS: usize = 16;

static NEXT_TX_ID: AtomicU16 = AtomicU16::new(1);

/// DNS record type queried by the resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    AAAA = 28,
}

/// Distinguishes DNS resolution context so proxy/encrypted-DNS bootstrap
/// stays strictly isolated from regular target/rule resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvePurpose {
    /// Resolving proxy outbound server hostnames or DoT/DoH server hostnames.
    Bootstrap,
    /// Resolving user DIRECT TCP/UDP target domains.
    DirectTarget,
    /// Resolving domains during sequential `IP-CIDR` rule evaluation.
    RuleEvaluation,
    /// Resolving probe URLs during outbound health checks.
    HealthCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CacheScope {
    Bootstrap,
    Standard,
}

impl From<ResolvePurpose> for CacheScope {
    fn from(purpose: ResolvePurpose) -> Self {
        match purpose {
            ResolvePurpose::Bootstrap => Self::Bootstrap,
            ResolvePurpose::DirectTarget
            | ResolvePurpose::RuleEvaluation
            | ResolvePurpose::HealthCheck => Self::Standard,
        }
    }
}

/// Configured DNS upstream endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsUpstream {
    /// OS system resolver (`tokio::net::lookup_host`). Only used when explicitly configured.
    System,
    /// Plain DNS over UDP (must use a concrete IP address).
    Udp { addr: SocketAddr },
    /// Plain DNS over TCP (must use a concrete IP address).
    Tcp { addr: SocketAddr },
    /// DNS-over-TLS (RFC 7858).
    Dot { target: TargetAddr, sni: String },
    /// DNS-over-HTTPS (RFC 8484, HTTP/1.1 POST `application/dns-message`).
    Doh {
        target: TargetAddr,
        host_header: String,
        path: String,
        sni: String,
    },
}

impl DnsUpstream {
    /// Parses a DNS upstream specification string.
    ///
    /// Supported forms:
    /// - `system`
    /// - `1.2.3.4` / `1.2.3.4:5353` / `[::1]` / `[::1]:5353`
    /// - `udp://1.2.3.4[:53]`
    /// - `tcp://1.2.3.4[:53]`
    /// - `tls://host[:853]`
    /// - `https://host[:443][/dns-query]`
    pub fn parse(raw: &str) -> Result<Self, DnsConfigError> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(DnsConfigError::InvalidUpstream {
                spec: raw.to_string(),
                reason: "upstream specification cannot be empty".to_string(),
            });
        }

        if s.eq_ignore_ascii_case("system") {
            return Ok(Self::System);
        }

        if let Some(rest) = s.strip_prefix("udp://") {
            let addr = parse_ip_socket_addr(rest, DEFAULT_DNS_PORT, raw)?;
            return Ok(Self::Udp { addr });
        }

        if let Some(rest) = s.strip_prefix("tcp://") {
            let addr = parse_ip_socket_addr(rest, DEFAULT_DNS_PORT, raw)?;
            return Ok(Self::Tcp { addr });
        }

        if let Some(rest) = s.strip_prefix("tls://") {
            if rest.contains('/') || rest.contains('?') || rest.contains('@') {
                return Err(DnsConfigError::InvalidUpstream {
                    spec: raw.to_string(),
                    reason: "tls:// upstream cannot contain path, query, or userinfo".to_string(),
                });
            }
            let target = parse_target_with_default_port(rest, DEFAULT_DOT_PORT, raw)?;
            let sni = target.host.to_string();
            return Ok(Self::Dot { target, sni });
        }

        if let Some(rest) = s.strip_prefix("https://") {
            if rest.contains('@') {
                return Err(DnsConfigError::InvalidUpstream {
                    spec: raw.to_string(),
                    reason: "https:// upstream cannot contain userinfo".to_string(),
                });
            }
            let (authority, path) = match rest.find('/') {
                Some(idx) => {
                    let p = &rest[idx..];
                    if p.is_empty() {
                        (&rest[..idx], "/dns-query".to_string())
                    } else {
                        (&rest[..idx], p.to_string())
                    }
                }
                None => (rest, "/dns-query".to_string()),
            };
            let target = parse_target_with_default_port(authority, DEFAULT_DOH_PORT, raw)?;
            let sni = target.host.to_string();
            let host_header = match (&target.host, target.port) {
                (TargetHost::Ip(IpAddr::V6(v6)), 443) => format!("[{v6}]"),
                (TargetHost::Ip(IpAddr::V6(v6)), p) => format!("[{v6}]:{p}"),
                (h, 443) => h.to_string(),
                (h, p) => format!("{h}:{p}"),
            };
            return Ok(Self::Doh {
                target,
                host_header,
                path,
                sni,
            });
        }

        if s.contains("://") {
            return Err(DnsConfigError::InvalidUpstream {
                spec: raw.to_string(),
                reason: "unsupported DNS scheme (expected udp://, tcp://, tls://, https://, or IP)"
                    .to_string(),
            });
        }

        // Bare IP or IP:port defaults to plain UDP DNS
        let addr = parse_ip_socket_addr(s, DEFAULT_DNS_PORT, raw)?;
        Ok(Self::Udp { addr })
    }

    /// Returns `true` if this upstream uses a domain name that requires bootstrap resolution.
    pub fn requires_bootstrap(&self) -> bool {
        match self {
            Self::Dot { target, .. } | Self::Doh { target, .. } => {
                matches!(target.host, TargetHost::Domain(_))
            }
            Self::System | Self::Udp { .. } | Self::Tcp { .. } => false,
        }
    }

    /// Returns `true` if this upstream is valid as a bootstrap DNS server
    /// (IP-only plain UDP/TCP or explicit `system`).
    pub fn is_valid_bootstrap(&self) -> bool {
        matches!(self, Self::System | Self::Udp { .. } | Self::Tcp { .. })
    }
}

impl fmt::Display for DnsUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System => write!(f, "system"),
            Self::Udp { addr } => write!(f, "udp://{addr}"),
            Self::Tcp { addr } => write!(f, "tcp://{addr}"),
            Self::Dot { target, .. } => write!(f, "tls://{target}"),
            Self::Doh { target, path, .. } => write!(f, "https://{target}{path}"),
        }
    }
}

fn parse_ip_socket_addr(
    input: &str,
    default_port: u16,
    raw_spec: &str,
) -> Result<SocketAddr, DnsConfigError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.contains('/') {
        return Err(DnsConfigError::InvalidUpstream {
            spec: raw_spec.to_string(),
            reason: "expected IP or IP:port".to_string(),
        });
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err(DnsConfigError::InvalidUpstream {
                spec: raw_spec.to_string(),
                reason: "DNS port cannot be 0".to_string(),
            });
        }
        return Ok(sock);
    }
    let ip_str = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| DnsConfigError::InvalidUpstream {
            spec: raw_spec.to_string(),
            reason: "plain UDP/TCP DNS upstream must use an IP address (not a domain)".to_string(),
        })?;
    Ok(SocketAddr::new(ip, default_port))
}

fn parse_target_with_default_port(
    authority: &str,
    default_port: u16,
    raw_spec: &str,
) -> Result<TargetAddr, DnsConfigError> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(DnsConfigError::InvalidUpstream {
            spec: raw_spec.to_string(),
            reason: "empty host in DNS upstream".to_string(),
        });
    }

    let target: TargetAddr = if trimmed.starts_with('[') {
        if trimmed.ends_with(']') {
            let host = TargetHost::parse(trimmed).map_err(|e| DnsConfigError::InvalidUpstream {
                spec: raw_spec.to_string(),
                reason: e.to_string(),
            })?;
            TargetAddr::new(host, default_port)
        } else {
            trimmed
                .parse()
                .map_err(
                    |e: crate::address::AddressParseError| DnsConfigError::InvalidUpstream {
                        spec: raw_spec.to_string(),
                        reason: e.to_string(),
                    },
                )?
        }
    } else if trimmed.parse::<IpAddr>().is_ok() {
        let host = TargetHost::parse(trimmed).map_err(|e| DnsConfigError::InvalidUpstream {
            spec: raw_spec.to_string(),
            reason: e.to_string(),
        })?;
        TargetAddr::new(host, default_port)
    } else if trimmed.contains(':') {
        trimmed
            .parse()
            .map_err(
                |e: crate::address::AddressParseError| DnsConfigError::InvalidUpstream {
                    spec: raw_spec.to_string(),
                    reason: e.to_string(),
                },
            )?
    } else {
        let host = TargetHost::parse(trimmed).map_err(|e| DnsConfigError::InvalidUpstream {
            spec: raw_spec.to_string(),
            reason: e.to_string(),
        })?;
        TargetAddr::new(host, default_port)
    };

    if target.port == 0 {
        return Err(DnsConfigError::InvalidUpstream {
            spec: raw_spec.to_string(),
            reason: "DNS port cannot be 0".to_string(),
        });
    }
    Ok(target)
}

/// Errors returned while validating DNS configuration.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DnsConfigError {
    #[error("unsupported dns.mode '{mode}' (only 'real-ip' is supported in v0.2)")]
    UnsupportedMode { mode: String },

    #[error("invalid DNS upstream '{spec}': {reason}")]
    InvalidUpstream { spec: String, reason: String },

    #[error("dns.nameservers cannot be empty when dns.enable is true")]
    EmptyNameservers,

    #[error(
        "invalid dns.bootstrap entry '{spec}': bootstrap servers must be IP-based UDP/TCP or 'system'"
    )]
    InvalidBootstrapServer { spec: String },

    #[error("dns.bootstrap is required when encrypted DNS nameservers use domain hostnames")]
    MissingBootstrapForDomainEncryptedDns,

    #[error("invalid dns.{field}: must be greater than 0")]
    ZeroValue { field: &'static str },

    #[error("dns.max_ttl_secs ({max_secs}) must be >= dns.min_ttl_secs ({min_secs})")]
    InvalidTtlRange { min_secs: u64, max_secs: u64 },

    #[error("failed to load dns.ca_cert '{path}': {reason}")]
    InvalidCaCert { path: String, reason: String },

    #[error("failed to build DNS TLS configuration: {0}")]
    TlsConfig(String),
}

/// Validated independent DNS configuration.
#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub enable: bool,
    pub nameservers: Vec<DnsUpstream>,
    pub fallback: Vec<DnsUpstream>,
    pub bootstrap: Vec<DnsUpstream>,
    pub timeout: Duration,
    pub cache_size: usize,
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    pub negative_ttl: Duration,
    pub prefer_ipv4: bool,
    pub ca_cert: Option<PathBuf>,
    pub skip_cert_verify: bool,
    pub allow_tls12: bool,
    pub tls_config_dot: Arc<rustls::ClientConfig>,
    pub tls_config_doh: Arc<rustls::ClientConfig>,
}

impl PartialEq for DnsConfig {
    fn eq(&self, other: &Self) -> bool {
        self.enable == other.enable
            && self.nameservers == other.nameservers
            && self.fallback == other.fallback
            && self.bootstrap == other.bootstrap
            && self.timeout == other.timeout
            && self.cache_size == other.cache_size
            && self.min_ttl == other.min_ttl
            && self.max_ttl == other.max_ttl
            && self.negative_ttl == other.negative_ttl
            && self.prefer_ipv4 == other.prefer_ipv4
            && self.ca_cert == other.ca_cert
            && self.skip_cert_verify == other.skip_cert_verify
            && self.allow_tls12 == other.allow_tls12
    }
}
impl Eq for DnsConfig {}

impl Default for DnsConfig {
    /// Default configuration when `dns:` is omitted: preserves system resolver mode.
    fn default() -> Self {
        let empty: Vec<String> = Vec::new();
        let tls_dot = build_tls_client_config_with_options(&empty, false, false, &[])
            .expect("default DoT TLS config");
        let alpn_h1 = vec!["http/1.1".to_string()];
        let tls_doh = build_tls_client_config_with_options(&alpn_h1, false, false, &[])
            .expect("default DoH TLS config");
        Self {
            enable: false,
            nameservers: vec![DnsUpstream::System],
            fallback: Vec::new(),
            bootstrap: vec![DnsUpstream::System],
            timeout: DEFAULT_DNS_TIMEOUT,
            cache_size: DEFAULT_DNS_CACHE_SIZE,
            min_ttl: Duration::ZERO,
            max_ttl: DEFAULT_DNS_MAX_TTL,
            negative_ttl: DEFAULT_DNS_NEGATIVE_TTL,
            prefer_ipv4: true,
            ca_cert: None,
            skip_cert_verify: false,
            allow_tls12: false,
            tls_config_dot: tls_dot,
            tls_config_doh: tls_doh,
        }
    }
}

impl DnsConfig {
    /// Validates raw parameters and constructs a `DnsConfig` using Yachiyo's default TLS 1.3 baseline.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        enable: bool,
        mode: &str,
        nameservers_raw: &[String],
        fallback_raw: &[String],
        bootstrap_raw: &[String],
        timeout_secs: u64,
        cache_size: usize,
        min_ttl_secs: u64,
        max_ttl_secs: u64,
        negative_ttl_secs: u64,
        prefer_ipv4: bool,
        ca_cert: Option<PathBuf>,
        skip_cert_verify: bool,
    ) -> Result<Self, DnsConfigError> {
        Self::build_with_tls_options(
            enable,
            mode,
            nameservers_raw,
            fallback_raw,
            bootstrap_raw,
            timeout_secs,
            cache_size,
            min_ttl_secs,
            max_ttl_secs,
            negative_ttl_secs,
            prefer_ipv4,
            ca_cert,
            skip_cert_verify,
            false,
        )
    }

    /// Validates raw parameters and constructs a `DnsConfig` with explicit TLS version options.
    #[allow(clippy::too_many_arguments)]
    pub fn build_with_tls_options(
        enable: bool,
        mode: &str,
        nameservers_raw: &[String],
        fallback_raw: &[String],
        bootstrap_raw: &[String],
        timeout_secs: u64,
        cache_size: usize,
        min_ttl_secs: u64,
        max_ttl_secs: u64,
        negative_ttl_secs: u64,
        prefer_ipv4: bool,
        ca_cert: Option<PathBuf>,
        skip_cert_verify: bool,
        allow_tls12: bool,
    ) -> Result<Self, DnsConfigError> {
        if !mode.eq_ignore_ascii_case("real-ip") {
            return Err(DnsConfigError::UnsupportedMode {
                mode: mode.to_string(),
            });
        }
        if timeout_secs == 0 {
            return Err(DnsConfigError::ZeroValue {
                field: "timeout_secs",
            });
        }
        if cache_size == 0 {
            return Err(DnsConfigError::ZeroValue {
                field: "cache_size",
            });
        }
        if max_ttl_secs < min_ttl_secs {
            return Err(DnsConfigError::InvalidTtlRange {
                min_secs: min_ttl_secs,
                max_secs: max_ttl_secs,
            });
        }

        let mut nameservers = Vec::with_capacity(nameservers_raw.len());
        for s in nameservers_raw {
            nameservers.push(DnsUpstream::parse(s)?);
        }
        let mut fallback = Vec::with_capacity(fallback_raw.len());
        for s in fallback_raw {
            fallback.push(DnsUpstream::parse(s)?);
        }
        let mut bootstrap = Vec::with_capacity(bootstrap_raw.len());
        for s in bootstrap_raw {
            let parsed = DnsUpstream::parse(s)?;
            if !parsed.is_valid_bootstrap() {
                return Err(DnsConfigError::InvalidBootstrapServer {
                    spec: s.to_string(),
                });
            }
            bootstrap.push(parsed);
        }

        if enable {
            if nameservers.is_empty() {
                return Err(DnsConfigError::EmptyNameservers);
            }

            let needs_bootstrap = nameservers
                .iter()
                .chain(fallback.iter())
                .any(DnsUpstream::requires_bootstrap);
            if needs_bootstrap && bootstrap.is_empty() {
                return Err(DnsConfigError::MissingBootstrapForDomainEncryptedDns);
            }

            if bootstrap.is_empty() {
                // Only IP-based plain UDP/TCP servers from nameservers/fallback can serve as implicit bootstrap;
                // never silently fall back to system DNS when explicit servers are configured.
                bootstrap = nameservers
                    .iter()
                    .chain(fallback.iter())
                    .filter(|u| u.is_valid_bootstrap())
                    .cloned()
                    .collect();
            }
        } else {
            if nameservers.is_empty() {
                nameservers.push(DnsUpstream::System);
            }
            if bootstrap.is_empty() {
                bootstrap.push(DnsUpstream::System);
            }
        }

        let custom_ca_certs = match &ca_cert {
            Some(path) => {
                if path.as_os_str().is_empty() {
                    return Err(DnsConfigError::InvalidCaCert {
                        path: String::new(),
                        reason: "ca_cert cannot be empty".to_string(),
                    });
                }
                load_ca_certs_from_file(path).map_err(|e| DnsConfigError::InvalidCaCert {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                })?
            }
            None => Vec::new(),
        };

        let dot_alpn = vec!["dot".to_string()];
        let doh_alpn = vec!["http/1.1".to_string()];
        let tls_config_dot = build_tls_client_config_with_options(
            &dot_alpn,
            skip_cert_verify,
            allow_tls12,
            &custom_ca_certs,
        )
        .map_err(|e| DnsConfigError::TlsConfig(e.to_string()))?;
        let tls_config_doh = build_tls_client_config_with_options(
            &doh_alpn,
            skip_cert_verify,
            allow_tls12,
            &custom_ca_certs,
        )
        .map_err(|e| DnsConfigError::TlsConfig(e.to_string()))?;

        Ok(Self {
            enable,
            nameservers,
            fallback,
            bootstrap,
            timeout: Duration::from_secs(timeout_secs),
            cache_size,
            min_ttl: Duration::from_secs(min_ttl_secs),
            max_ttl: Duration::from_secs(max_ttl_secs),
            negative_ttl: Duration::from_secs(negative_ttl_secs),
            prefer_ipv4,
            ca_cert,
            skip_cert_verify,
            allow_tls12,
            tls_config_dot,
            tls_config_doh,
        })
    }
}

/// Snapshot of independent DNS resolver telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsStatsSnapshot {
    pub queries_total: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub negative_hits: u64,
    pub fallback_queries: u64,
    pub bootstrap_queries: u64,
    pub errors_total: u64,
    pub cache_entries: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    scope: CacheScope,
    domain: String,
    qtype: RecordType,
}

#[derive(Debug, Clone)]
enum CacheValue {
    Positive(Vec<IpAddr>),
    Negative,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    value: CacheValue,
    expires_at: Instant,
    seq: u64,
}

#[derive(Debug)]
struct BoundedDnsCache {
    capacity: usize,
    next_seq: u64,
    entries: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<(CacheKey, u64)>,
}

impl BoundedDnsCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_seq: 1,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, key: &CacheKey, now: Instant) -> Option<CacheValue> {
        let expired = now >= self.entries.get(key)?.expires_at;
        if expired {
            self.entries.remove(key);
            return None;
        }
        self.entries.get(key).map(|e| e.value.clone())
    }

    fn insert(&mut self, key: CacheKey, value: CacheValue, ttl: Duration, now: Instant) {
        if ttl.is_zero() {
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let expires_at = now + ttl;
        self.entries.insert(
            key.clone(),
            CacheEntry {
                value,
                expires_at,
                seq,
            },
        );
        self.order.push_back((key, seq));

        while self.entries.len() > self.capacity {
            match self.order.pop_front() {
                Some((old_key, old_seq)) => {
                    if let Some(cur) = self.entries.get(&old_key) {
                        if cur.seq == old_seq {
                            self.entries.remove(&old_key);
                        }
                    }
                }
                None => break,
            }
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Independent DNS resolver with isolated bootstrap path, bounded TTL cache,
/// DoT/DoH encrypted transport, and explicit fallback policy.
#[derive(Debug)]
pub struct Resolver {
    config: DnsConfig,
    cache: RwLock<BoundedDnsCache>,
    queries_total: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    negative_hits: AtomicU64,
    fallback_queries: AtomicU64,
    bootstrap_queries: AtomicU64,
    errors_total: AtomicU64,
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new(DnsConfig::default())
    }
}

impl Resolver {
    /// Creates a new [`Resolver`] from a validated [`DnsConfig`].
    pub fn new(config: DnsConfig) -> Self {
        let cap = config.cache_size;
        Self {
            config,
            cache: RwLock::new(BoundedDnsCache::new(cap)),
            queries_total: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            negative_hits: AtomicU64::new(0),
            fallback_queries: AtomicU64::new(0),
            bootstrap_queries: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
        }
    }

    /// Creates a default `Arc<Resolver>` using the OS system resolver (for CLI/no-DNS config mode).
    pub fn system_default() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Returns the underlying DNS configuration.
    pub fn config(&self) -> &DnsConfig {
        &self.config
    }

    /// Returns a point-in-time snapshot of resolver telemetry.
    pub fn stats(&self) -> DnsStatsSnapshot {
        let cache_entries = self.cache.read().map(|c| c.len()).unwrap_or(0);
        DnsStatsSnapshot {
            queries_total: self.queries_total.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            negative_hits: self.negative_hits.load(Ordering::Relaxed),
            fallback_queries: self.fallback_queries.load(Ordering::Relaxed),
            bootstrap_queries: self.bootstrap_queries.load(Ordering::Relaxed),
            errors_total: self.errors_total.load(Ordering::Relaxed),
            cache_entries,
        }
    }

    /// Resolves a `TargetAddr` into candidate `SocketAddr`s according to `purpose`.
    pub async fn resolve_socket_addrs(
        &self,
        target: &TargetAddr,
        purpose: ResolvePurpose,
    ) -> Result<Vec<SocketAddr>, Error> {
        match &target.host {
            TargetHost::Ip(ip) => Ok(vec![SocketAddr::new(*ip, target.port)]),
            TargetHost::Domain(domain) => {
                let ips = self.resolve_ips(domain, purpose).await?;
                Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, target.port))
                    .collect())
            }
        }
    }

    /// Resolves a domain name into a non-empty list of IP addresses according to `purpose`.
    pub async fn resolve_ips(
        &self,
        domain: &str,
        purpose: ResolvePurpose,
    ) -> Result<Vec<IpAddr>, Error> {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "cannot resolve empty domain name",
            ));
        }

        // Fast-path if someone passed an IP literal inside Domain variant.
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        self.queries_total.fetch_add(1, Ordering::Relaxed);
        if purpose == ResolvePurpose::Bootstrap {
            self.bootstrap_queries.fetch_add(1, Ordering::Relaxed);
        }

        let upstreams = match purpose {
            ResolvePurpose::Bootstrap => &self.config.bootstrap,
            ResolvePurpose::DirectTarget
            | ResolvePurpose::RuleEvaluation
            | ResolvePurpose::HealthCheck => &self.config.nameservers,
        };

        // Explicit OS system resolver path when configured (or dns.enable = false)
        if !self.config.enable
            || (upstreams.len() == 1 && matches!(upstreams[0], DnsUpstream::System))
        {
            return self.resolve_via_system(&normalized).await;
        }

        let scope = CacheScope::from(purpose);
        let (res_v4, res_v6) = tokio::join!(
            self.resolve_record(&normalized, RecordType::A, scope, purpose),
            self.resolve_record(&normalized, RecordType::AAAA, scope, purpose),
        );

        let mut combined = Vec::new();
        let mut last_err = None;

        let (first, second) = if self.config.prefer_ipv4 {
            (res_v4, res_v6)
        } else {
            (res_v6, res_v4)
        };

        for res in [first, second] {
            match res {
                Ok(ips) => {
                    for ip in ips {
                        if !combined.contains(&ip) {
                            combined.push(ip);
                        }
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }

        if !combined.is_empty() {
            return Ok(combined);
        }

        self.errors_total.fetch_add(1, Ordering::Relaxed);
        Err(last_err.unwrap_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("DNS resolution returned 0 addresses for '{normalized}'"),
            )
        }))
    }

    async fn resolve_record(
        &self,
        domain: &str,
        qtype: RecordType,
        scope: CacheScope,
        purpose: ResolvePurpose,
    ) -> Result<Vec<IpAddr>, Error> {
        let key = CacheKey {
            scope,
            domain: domain.to_string(),
            qtype,
        };
        let now = Instant::now();
        if let Ok(mut cache) = self.cache.write() {
            if let Some(cached) = cache.get(&key, now) {
                match cached {
                    CacheValue::Positive(ips) => {
                        self.cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(ips);
                    }
                    CacheValue::Negative => {
                        self.cache_hits.fetch_add(1, Ordering::Relaxed);
                        self.negative_hits.fetch_add(1, Ordering::Relaxed);
                        return Err(Error::new(
                            ErrorKind::NotFound,
                            format!("negative DNS cache hit for {domain} ({qtype:?})"),
                        ));
                    }
                }
            }
        }

        self.cache_misses.fetch_add(1, Ordering::Relaxed);

        let primary_list = match purpose {
            ResolvePurpose::Bootstrap => &self.config.bootstrap,
            ResolvePurpose::DirectTarget
            | ResolvePurpose::RuleEvaluation
            | ResolvePurpose::HealthCheck => &self.config.nameservers,
        };

        let mut last_err = None;
        let mut got_authoritative_empty = false;
        let mut neg_ttl = self.config.negative_ttl;

        for upstream in primary_list {
            match self.query_upstream(upstream, domain, qtype).await {
                Ok(Outcome::Found { ips, ttl }) => {
                    let clamped = ttl.clamp(self.config.min_ttl, self.config.max_ttl);
                    if let Ok(mut cache) = self.cache.write() {
                        cache.insert(
                            key,
                            CacheValue::Positive(ips.clone()),
                            clamped,
                            Instant::now(),
                        );
                    }
                    return Ok(ips);
                }
                Ok(Outcome::Empty { ttl }) => {
                    got_authoritative_empty = true;
                    neg_ttl = neg_ttl.min(ttl.max(Duration::from_secs(1)));
                    break;
                }
                Err(e) => {
                    debug!(
                        domain = %domain,
                        qtype = ?qtype,
                        upstream = %upstream,
                        purpose = ?purpose,
                        error = %e,
                        "primary DNS upstream query failed"
                    );
                    last_err = Some(e);
                }
            }
        }

        if !got_authoritative_empty
            && purpose != ResolvePurpose::Bootstrap
            && !self.config.fallback.is_empty()
        {
            self.fallback_queries.fetch_add(1, Ordering::Relaxed);
            for upstream in &self.config.fallback {
                match self.query_upstream(upstream, domain, qtype).await {
                    Ok(Outcome::Found { ips, ttl }) => {
                        let clamped = ttl.clamp(self.config.min_ttl, self.config.max_ttl);
                        if let Ok(mut cache) = self.cache.write() {
                            cache.insert(
                                key,
                                CacheValue::Positive(ips.clone()),
                                clamped,
                                Instant::now(),
                            );
                        }
                        return Ok(ips);
                    }
                    Ok(Outcome::Empty { ttl }) => {
                        got_authoritative_empty = true;
                        neg_ttl = neg_ttl.min(ttl.max(Duration::from_secs(1)));
                        break;
                    }
                    Err(e) => {
                        debug!(
                            domain = %domain,
                            qtype = ?qtype,
                            upstream = %upstream,
                            error = %e,
                            "fallback DNS upstream query failed"
                        );
                        last_err = Some(e);
                    }
                }
            }
        }

        if got_authoritative_empty {
            if !self.config.negative_ttl.is_zero() {
                if let Ok(mut cache) = self.cache.write() {
                    cache.insert(key, CacheValue::Negative, neg_ttl, Instant::now());
                }
            }
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("DNS returned no records for {domain} ({qtype:?})"),
            ));
        }

        Err(last_err.unwrap_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("all DNS upstreams failed for {domain} ({qtype:?})"),
            )
        }))
    }

    async fn query_upstream(
        &self,
        upstream: &DnsUpstream,
        domain: &str,
        qtype: RecordType,
    ) -> Result<Outcome, Error> {
        match upstream {
            DnsUpstream::System => {
                let ips = self.resolve_via_system_typed(domain, qtype).await?;
                if ips.is_empty() {
                    Ok(Outcome::Empty {
                        ttl: self.config.negative_ttl,
                    })
                } else {
                    Ok(Outcome::Found {
                        ips,
                        ttl: Duration::from_secs(60),
                    })
                }
            }
            DnsUpstream::Udp { addr } => self.query_udp(*addr, domain, qtype).await,
            DnsUpstream::Tcp { addr } => self.query_tcp(*addr, domain, qtype).await,
            DnsUpstream::Dot { target, sni } => self.query_dot(target, sni, domain, qtype).await,
            DnsUpstream::Doh {
                target,
                host_header,
                path,
                sni,
            } => {
                self.query_doh(target, host_header, path, sni, domain, qtype)
                    .await
            }
        }
    }

    async fn resolve_via_system(&self, domain: &str) -> Result<Vec<IpAddr>, Error> {
        let fut = tokio::net::lookup_host((domain, 0));
        let addrs = tokio::time::timeout(self.config.timeout, fut)
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::TimedOut,
                    format!("system DNS lookup timed out for '{domain}'"),
                )
            })?
            .map_err(|e| {
                Error::new(
                    ErrorKind::NotFound,
                    format!("system DNS lookup failed for '{domain}': {e}"),
                )
            })?;

        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for sa in addrs {
            let ip = sa.ip();
            match ip {
                IpAddr::V4(_) if !v4.contains(&ip) => v4.push(ip),
                IpAddr::V6(_) if !v6.contains(&ip) => v6.push(ip),
                _ => {}
            }
        }
        let mut out = if self.config.prefer_ipv4 {
            v4.into_iter().chain(v6).collect::<Vec<_>>()
        } else {
            v6.into_iter().chain(v4).collect::<Vec<_>>()
        };
        if out.is_empty() {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("system DNS returned 0 addresses for '{domain}'"),
            ));
        }
        out.dedup();
        Ok(out)
    }

    async fn resolve_via_system_typed(
        &self,
        domain: &str,
        qtype: RecordType,
    ) -> Result<Vec<IpAddr>, Error> {
        let all = self.resolve_via_system(domain).await?;
        let filtered: Vec<IpAddr> = all
            .into_iter()
            .filter(|ip| match qtype {
                RecordType::A => ip.is_ipv4(),
                RecordType::AAAA => ip.is_ipv6(),
            })
            .collect();
        Ok(filtered)
    }

    async fn query_udp(
        &self,
        server_addr: SocketAddr,
        domain: &str,
        qtype: RecordType,
    ) -> Result<Outcome, Error> {
        let tx_id = next_tx_id();
        let query = build_dns_query(tx_id, domain, qtype)?;
        let timeout = self.config.timeout;

        let bind_addr = if server_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };

        let resp_bytes = tokio::time::timeout(timeout, async {
            let sock = UdpSocket::bind(bind_addr).await?;
            sock.connect(server_addr).await?;
            sock.send(&query).await?;
            let mut buf = vec![0u8; 4096];
            let n = sock.recv(&mut buf).await?;
            buf.truncate(n);
            Ok::<Vec<u8>, Error>(buf)
        })
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::TimedOut,
                format!("UDP DNS query to {server_addr} timed out"),
            )
        })??;

        let parsed = parse_dns_response(tx_id, qtype, &resp_bytes)?;
        if parsed.truncated {
            debug!(server = %server_addr, domain = %domain, "UDP DNS truncated (TC=1), retrying via TCP");
            return self.query_tcp(server_addr, domain, qtype).await;
        }
        Ok(parsed.into_outcome(self.config.negative_ttl))
    }

    async fn query_tcp(
        &self,
        server_addr: SocketAddr,
        domain: &str,
        qtype: RecordType,
    ) -> Result<Outcome, Error> {
        let tx_id = next_tx_id();
        let query = build_dns_query(tx_id, domain, qtype)?;
        let timeout = self.config.timeout;

        let resp_bytes = tokio::time::timeout(timeout, async {
            let mut stream = TcpStream::connect(server_addr).await?;
            let len_u16 = u16::try_from(query.len()).map_err(|_| {
                Error::new(ErrorKind::InvalidInput, "DNS query exceeds 65535 bytes")
            })?;
            let mut framed = Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&len_u16.to_be_bytes());
            framed.extend_from_slice(&query);
            stream.write_all(&framed).await?;
            stream.flush().await?;

            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await?;
            let resp_len = u16::from_be_bytes(len_buf) as usize;
            if resp_len < 12 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("TCP DNS response too short ({resp_len} bytes)"),
                ));
            }
            let mut resp = vec![0u8; resp_len];
            stream.read_exact(&mut resp).await?;
            Ok::<Vec<u8>, Error>(resp)
        })
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::TimedOut,
                format!("TCP DNS query to {server_addr} timed out"),
            )
        })??;

        let parsed = parse_dns_response(tx_id, qtype, &resp_bytes)?;
        Ok(parsed.into_outcome(self.config.negative_ttl))
    }

    async fn resolve_encrypted_server_addr(
        &self,
        target: &TargetAddr,
    ) -> Result<SocketAddr, Error> {
        match &target.host {
            TargetHost::Ip(ip) => Ok(SocketAddr::new(*ip, target.port)),
            TargetHost::Domain(domain) => {
                // BoxFuture avoids infinite async recursion in type checking while keeping
                // Bootstrap strictly isolated from encrypted DNS servers.
                let ips = Box::pin(self.resolve_ips(domain, ResolvePurpose::Bootstrap)).await?;
                let first = ips.into_iter().next().ok_or_else(|| {
                    Error::new(
                        ErrorKind::NotFound,
                        format!("bootstrap DNS returned 0 addresses for '{domain}'"),
                    )
                })?;
                Ok(SocketAddr::new(first, target.port))
            }
        }
    }

    async fn query_dot(
        &self,
        target: &TargetAddr,
        sni: &str,
        domain: &str,
        qtype: RecordType,
    ) -> Result<Outcome, Error> {
        let server_addr = self.resolve_encrypted_server_addr(target).await?;
        let server_name = parse_server_name(sni)?;
        let tx_id = next_tx_id();
        let query = build_dns_query(tx_id, domain, qtype)?;
        let timeout = self.config.timeout;
        let connector = TlsConnector::from(Arc::clone(&self.config.tls_config_dot));

        let resp_bytes = tokio::time::timeout(timeout, async {
            let tcp = TcpStream::connect(server_addr).await?;
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| Error::new(ErrorKind::InvalidData, format!("DoT TLS error: {e}")))?;

            let len_u16 = u16::try_from(query.len()).map_err(|_| {
                Error::new(ErrorKind::InvalidInput, "DoT query exceeds 65535 bytes")
            })?;
            let mut framed = Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&len_u16.to_be_bytes());
            framed.extend_from_slice(&query);
            tls.write_all(&framed).await?;
            tls.flush().await?;

            let mut len_buf = [0u8; 2];
            tls.read_exact(&mut len_buf).await?;
            let resp_len = u16::from_be_bytes(len_buf) as usize;
            if resp_len < 12 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("DoT response too short ({resp_len} bytes)"),
                ));
            }
            let mut resp = vec![0u8; resp_len];
            tls.read_exact(&mut resp).await?;
            let _ = tls.shutdown().await;
            Ok::<Vec<u8>, Error>(resp)
        })
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::TimedOut,
                format!("DoT DNS query to {target} timed out"),
            )
        })??;

        let parsed = parse_dns_response(tx_id, qtype, &resp_bytes)?;
        Ok(parsed.into_outcome(self.config.negative_ttl))
    }

    async fn query_doh(
        &self,
        target: &TargetAddr,
        host_header: &str,
        path: &str,
        sni: &str,
        domain: &str,
        qtype: RecordType,
    ) -> Result<Outcome, Error> {
        let server_addr = self.resolve_encrypted_server_addr(target).await?;
        let server_name = parse_server_name(sni)?;
        // RFC 8484 §4.1 recommends transaction ID 0 for DoH queries.
        let tx_id = 0;
        let query = build_dns_query(tx_id, domain, qtype)?;
        let timeout = self.config.timeout;
        let connector = TlsConnector::from(Arc::clone(&self.config.tls_config_doh));

        let resp_bytes = tokio::time::timeout(timeout, async {
            let tcp = TcpStream::connect(server_addr).await?;
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| Error::new(ErrorKind::InvalidData, format!("DoH TLS error: {e}")))?;

            let req_headers = format!(
                "POST {path} HTTP/1.1\r\n\
                 Host: {host_header}\r\n\
                 Content-Type: application/dns-message\r\n\
                 Accept: application/dns-message\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n",
                query.len()
            );
            tls.write_all(req_headers.as_bytes()).await?;
            tls.write_all(&query).await?;
            tls.flush().await?;

            read_doh_http_response(&mut tls).await
        })
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::TimedOut,
                format!("DoH DNS query to {target}{path} timed out"),
            )
        })??;

        let parsed = parse_dns_response(tx_id, qtype, &resp_bytes)?;
        Ok(parsed.into_outcome(self.config.negative_ttl))
    }
}

fn parse_server_name(sni: &str) -> Result<ServerName<'static>, Error> {
    if let Ok(ip) = sni.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(sni.to_string()).map_err(|e| {
        Error::new(
            ErrorKind::InvalidInput,
            format!("invalid DNS TLS server name '{sni}': {e}"),
        )
    })
}

async fn read_doh_http_response<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Vec<u8>, Error> {
    let mut raw = Vec::with_capacity(2048);
    let mut buf = [0u8; 1024];

    let header_end = loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "EOF while reading DoH HTTP response headers",
            ));
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > MAX_DOH_HEADER_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "DoH HTTP response headers exceed 16 KiB limit",
            ));
        }
    };

    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| Error::new(ErrorKind::InvalidData, "non-UTF8 DoH HTTP response headers"))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                format!("invalid DoH HTTP status line: '{status_line}'"),
            )
        })?;
    if status_code != 200 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("DoH server returned HTTP status {status_code}"),
        ));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            let lval = val.trim();
            if lname == "content-length" {
                let len = lval.parse::<usize>().map_err(|_| {
                    Error::new(ErrorKind::InvalidData, "invalid DoH Content-Length header")
                })?;
                if len > MAX_DNS_MESSAGE_BYTES {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "DoH Content-Length exceeds 65535 bytes",
                    ));
                }
                content_length = Some(len);
            } else if lname == "transfer-encoding" && lval.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let mut body = raw[header_end + 4..].to_vec();
    if is_chunked {
        while body.len() <= MAX_DNS_MESSAGE_BYTES {
            if let Ok(decoded) = decode_http_chunked(&body) {
                return Ok(decoded);
            }
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
        return decode_http_chunked(&body);
    }

    if let Some(expected_len) = content_length {
        while body.len() < expected_len {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated DoH response body",
                ));
            }
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(expected_len);
        return Ok(body);
    }

    // Fallback: read until EOF bounded by MAX_DNS_MESSAGE_BYTES
    while body.len() <= MAX_DNS_MESSAGE_BYTES {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    if body.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "DoH response body exceeds 65535 bytes",
        ));
    }
    Ok(body)
}

fn decode_http_chunked(raw: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let rel_crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| Error::new(ErrorKind::UnexpectedEof, "incomplete chunk header"))?;
        let size_str = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid chunk size UTF-8"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid chunk hex size"))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len() + chunk_len > MAX_DNS_MESSAGE_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "chunked DoH body exceeds 65535 bytes",
            ));
        }
        if pos + chunk_len + 2 > raw.len() {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "incomplete chunk body",
            ));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        if &raw[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(Error::new(ErrorKind::InvalidData, "missing chunk CRLF"));
        }
        pos += chunk_len + 2;
    }
}

enum Outcome {
    Found { ips: Vec<IpAddr>, ttl: Duration },
    Empty { ttl: Duration },
}

#[derive(Debug)]
struct ParsedDnsWire {
    truncated: bool,
    rcode: u8,
    ips: Vec<IpAddr>,
    min_ttl: Option<u32>,
}

impl ParsedDnsWire {
    fn into_outcome(self, default_neg_ttl: Duration) -> Outcome {
        if self.rcode == 3 || self.ips.is_empty() {
            let ttl = self
                .min_ttl
                .map(|s| Duration::from_secs(s as u64))
                .unwrap_or(default_neg_ttl);
            Outcome::Empty { ttl }
        } else {
            let ttl = Duration::from_secs(self.min_ttl.unwrap_or(60) as u64);
            Outcome::Found { ips: self.ips, ttl }
        }
    }
}

fn next_tx_id() -> u16 {
    let seq = NEXT_TX_ID.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u16)
        .unwrap_or(0);
    let mixed = seq.wrapping_mul(0x9E37) ^ nanos;
    if mixed == 0 { 1 } else { mixed }
}

/// Builds a standard RFC 1035 DNS query packet (`RD = 1`, `QDCOUNT = 1`).
pub fn build_dns_query(id: u16, domain: &str, qtype: RecordType) -> Result<Vec<u8>, Error> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("invalid DNS query domain length: '{domain}'"),
        ));
    }

    let mut buf = Vec::with_capacity(12 + trimmed.len() + 6);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query with RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("invalid DNS label in '{domain}'"),
            ));
        }
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0x00);
    buf.extend_from_slice(&(qtype as u16).to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(buf)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize, Error> {
    let mut jumped = false;
    let mut end_offset = offset;
    for _ in 0..MAX_DNS_COMPRESSION_HOPS {
        if offset >= packet.len() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "truncated DNS name in packet",
            ));
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            return Ok(end_offset);
        }
        match len & 0xC0 {
            0xC0 => {
                if offset + 1 >= packet.len() {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "truncated DNS compression pointer",
                    ));
                }
                if !jumped {
                    end_offset = offset + 2;
                    jumped = true;
                }
                let ptr = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
                if ptr >= packet.len() {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "out-of-bounds DNS compression pointer",
                    ));
                }
                offset = ptr;
            }
            0x00 => {
                let next = offset + 1 + (len as usize);
                if next > packet.len() {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "DNS label exceeds packet bounds",
                    ));
                }
                offset = next;
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid DNS label type bits",
                ));
            }
        }
    }
    Err(Error::new(
        ErrorKind::InvalidData,
        "DNS name compression loop exceeded maximum hops",
    ))
}

/// Parses an RFC 1035 DNS wire response, validating transaction ID, QR bit, and RCODE.
fn parse_dns_response(
    expected_id: u16,
    expected_qtype: RecordType,
    packet: &[u8],
) -> Result<ParsedDnsWire, Error> {
    if packet.len() < 12 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("DNS response too short ({} bytes)", packet.len()),
        ));
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("DNS transaction ID mismatch: expected {expected_id}, got {id}"),
        ));
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "DNS packet is a query, not a response (QR=0)",
        ));
    }
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000F) as u8;

    // 0 = NOERROR, 3 = NXDOMAIN; other server errors (SERVFAIL=2, REFUSED=5, etc.) trigger fallback
    if rcode != 0 && rcode != 3 {
        return Err(Error::other(format!(
            "DNS server returned error RCODE {rcode}"
        )));
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        if pos + 4 > packet.len() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "truncated DNS question section",
            ));
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;

    for _ in 0..ancount {
        pos = skip_dns_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "truncated DNS answer record header",
            ));
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let ttl = u32::from_be_bytes([
            packet[pos + 4],
            packet[pos + 5],
            packet[pos + 6],
            packet[pos + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > packet.len() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "truncated DNS answer RDATA",
            ));
        }
        let rdata = &packet[pos..pos + rdlength];
        pos += rdlength;

        if rclass != 1 {
            continue;
        }
        if rtype == expected_qtype as u16 {
            match (expected_qtype, rdata.len()) {
                (RecordType::A, 4) => {
                    let ip = IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                }
                (RecordType::AAAA, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    let ip = IpAddr::V6(Ipv6Addr::from(octets));
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                }
                _ => {}
            }
        }
    }

    Ok(ParsedDnsWire {
        truncated,
        rcode,
        ips,
        min_ttl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_mock_dns_response(
        id: u16,
        domain: &str,
        qtype: RecordType,
        rcode: u8,
        ttl: u32,
        ips: &[IpAddr],
        truncated: bool,
    ) -> Vec<u8> {
        let mut resp = build_dns_query(id, domain, qtype).unwrap();
        // Set QR=1, RD=1, RA=1, optional TC, RCODE
        let flags: u16 = 0x8180 | if truncated { 0x0200 } else { 0 } | (rcode as u16 & 0x0F);
        resp[2..4].copy_from_slice(&flags.to_be_bytes());
        resp[6..8].copy_from_slice(&(ips.len() as u16).to_be_bytes());

        for ip in ips {
            // Name pointer to offset 12 (0xC00C)
            resp.extend_from_slice(&[0xC0, 0x0C]);
            match ip {
                IpAddr::V4(v4) => {
                    resp.extend_from_slice(&(RecordType::A as u16).to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&ttl.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    resp.extend_from_slice(&(RecordType::AAAA as u16).to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&ttl.to_be_bytes());
                    resp.extend_from_slice(&16u16.to_be_bytes());
                    resp.extend_from_slice(&v6.octets());
                }
            }
        }
        resp
    }

    #[test]
    fn test_dns_upstream_parsing_and_bootstrap_validation() {
        assert_eq!(DnsUpstream::parse("system").unwrap(), DnsUpstream::System);
        assert_eq!(
            DnsUpstream::parse("192.0.2.53").unwrap(),
            DnsUpstream::Udp {
                addr: "192.0.2.53:53".parse().unwrap()
            }
        );
        assert_eq!(
            DnsUpstream::parse("tcp://[2001:db8::53]:5353").unwrap(),
            DnsUpstream::Tcp {
                addr: "[2001:db8::53]:5353".parse().unwrap()
            }
        );
        let dot = DnsUpstream::parse("tls://dns.example.org").unwrap();
        assert!(dot.requires_bootstrap());
        assert!(!dot.is_valid_bootstrap());

        let doh = DnsUpstream::parse("https://dns.example.org:8443/custom").unwrap();
        assert!(doh.requires_bootstrap());
        assert_eq!(
            doh,
            DnsUpstream::Doh {
                target: TargetAddr::from_domain("dns.example.org", 8443).unwrap(),
                host_header: "dns.example.org:8443".to_string(),
                path: "/custom".to_string(),
                sni: "dns.example.org".to_string(),
            }
        );

        // Domain in udp:// must be rejected
        assert!(DnsUpstream::parse("udp://dns.example.org:53").is_err());
        // Unencrypted http:// DoH must be rejected
        assert!(DnsUpstream::parse("http://dns.example.org/dns-query").is_err());

        // Missing bootstrap for domain-based DoT/DoH must fail validation
        let err = DnsConfig::build(
            true,
            "real-ip",
            &["https://dns.example.org/dns-query".to_string()],
            &[],
            &[],
            5,
            1024,
            0,
            3600,
            60,
            true,
            None,
            false,
        )
        .unwrap_err();
        assert_eq!(err, DnsConfigError::MissingBootstrapForDomainEncryptedDns);

        // DoT inside bootstrap must fail validation (prevents bootstrap cycle)
        let err_boot = DnsConfig::build(
            true,
            "real-ip",
            &["192.0.2.53".to_string()],
            &[],
            &["tls://dns.example.org:853".to_string()],
            5,
            1024,
            0,
            3600,
            60,
            true,
            None,
            false,
        )
        .unwrap_err();
        assert!(matches!(
            err_boot,
            DnsConfigError::InvalidBootstrapServer { .. }
        ));
    }

    #[test]
    fn test_dns_wire_roundtrip_and_pointer_loop_protection() {
        let query = build_dns_query(0x1234, "app.example.org", RecordType::A).unwrap();
        let resp = build_mock_dns_response(
            0x1234,
            "app.example.org",
            RecordType::A,
            0,
            120,
            &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))],
            false,
        );
        let parsed = parse_dns_response(0x1234, RecordType::A, &resp).unwrap();
        assert_eq!(
            parsed.ips,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]
        );
        assert_eq!(parsed.min_ttl, Some(120));
        assert!(!parsed.truncated);

        // Self-referential compression pointer bomb at offset 12
        let mut loop_pkt = query.clone();
        loop_pkt[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 12;
        let err = parse_dns_response(0x1234, RecordType::A, &loop_pkt).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn test_udp_dns_cache_fallback_and_tcp_truncation_retry() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Primary UDP server returns TC=1 (truncated) -> forces TCP retry!
            let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dns_addr = udp_sock.local_addr().unwrap();
            let tcp_listener = tokio::net::TcpListener::bind(dns_addr).await.unwrap();
            let udp_hits = Arc::new(AtomicU64::new(0));
            let udp_hits_c = Arc::clone(&udp_hits);

            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
                    udp_hits_c.fetch_add(1, Ordering::Relaxed);
                    let id = u16::from_be_bytes([buf[0], buf[1]]);
                    let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);
                    let qt = if qtype == 28 {
                        RecordType::AAAA
                    } else {
                        RecordType::A
                    };
                    let trunc =
                        build_mock_dns_response(id, "tc.example.org", qt, 0, 300, &[], true);
                    let _ = udp_sock.send_to(&trunc, peer).await;
                }
            });

            tokio::spawn(async move {
                while let Ok((mut sock, _)) = tcp_listener.accept().await {
                    tokio::spawn(async move {
                        let mut lbuf = [0u8; 2];
                        if sock.read_exact(&mut lbuf).await.is_err() {
                            return;
                        }
                        let qlen = u16::from_be_bytes(lbuf) as usize;
                        let mut q = vec![0u8; qlen];
                        sock.read_exact(&mut q).await.unwrap();
                        let id = u16::from_be_bytes([q[0], q[1]]);
                        let qtype = u16::from_be_bytes([q[qlen - 4], q[qlen - 3]]);
                        let (qt, ips): (RecordType, Vec<IpAddr>) = if qtype == 28 {
                            (RecordType::AAAA, vec![])
                        } else {
                            (
                                RecordType::A,
                                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))],
                            )
                        };
                        let resp =
                            build_mock_dns_response(id, "tc.example.org", qt, 0, 300, &ips, false);
                        let rlen = (resp.len() as u16).to_be_bytes();
                        sock.write_all(&rlen).await.unwrap();
                        sock.write_all(&resp).await.unwrap();
                    });
                }
            });

            let cfg = DnsConfig::build(
                true,
                "real-ip",
                &[format!("udp://{dns_addr}")],
                &[],
                &[],
                2,
                16,
                0,
                3600,
                60,
                true,
                None,
                false,
            )
            .unwrap();
            let resolver = Resolver::new(cfg);

            let ips1 = resolver
                .resolve_ips("tc.example.org", ResolvePurpose::DirectTarget)
                .await
                .unwrap();
            assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]);
            let first_udp_hits = udp_hits.load(Ordering::Relaxed);
            assert_eq!(first_udp_hits, 2); // A + AAAA

            // Second lookup hits cache (both positive A and negative AAAA cached!) -> 0 additional UDP hits!
            let ips2 = resolver
                .resolve_ips("tc.example.org", ResolvePurpose::DirectTarget)
                .await
                .unwrap();
            assert_eq!(ips2, ips1);
            assert_eq!(udp_hits.load(Ordering::Relaxed), first_udp_hits);
            assert!(resolver.stats().cache_hits >= 1);
        });
    }
}
