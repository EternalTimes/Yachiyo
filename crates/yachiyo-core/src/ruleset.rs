// SPDX-License-Identifier: AGPL-3.0-only

//! Rule-Set providers (`rule_providers`), high-speed inverted domain Trie & IP CIDR indexes,
//! and controlled HTTPS provider refresh with atomic snapshot swap.

use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::address::{TargetAddr, TargetHost};
use crate::outbound::DirectDialer;
use crate::resolver::{ResolvePurpose, Resolver};
use crate::rule::{IpCidr, RuleEvalContext, RuleMatcher};

/// Maximum permitted rule-provider payload size (8 MiB).
pub const MAX_RULE_PROVIDER_BYTES: usize = 8 * 1024 * 1024;

/// Maximum permitted number of entries in a single rule provider.
pub const MAX_RULE_PROVIDER_ENTRIES: usize = 200_000;

/// Default HTTPS rule-provider refresh interval (24 hours).
pub const DEFAULT_RULE_PROVIDER_INTERVAL: Duration = Duration::from_secs(86_400);

/// Default HTTPS rule-provider download timeout (15 seconds).
pub const DEFAULT_RULE_PROVIDER_TIMEOUT: Duration = Duration::from_secs(15);

/// Matching behavior of a rule provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProviderBehavior {
    Domain,
    IpCidr,
    Classical,
}

/// Serialization format of a rule provider payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProviderFormat {
    Text,
    Yaml,
}

// ============================================================================
// 1. Inverted DNS Label Trie (O(labels) exact / suffix / wildcard matching)
// ============================================================================

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct DomainTrieNode {
    children: HashMap<String, DomainTrieNode>,
    /// Matches the domain at this exact label sequence.
    exact: bool,
    /// Matches any proper subdomain beneath this label sequence (`.example.com`).
    subdomains: bool,
}

/// Inverted DNS-label Trie supporting exact (`example.com`), subdomain (`.example.com`),
/// and inclusive suffix (`+.example.com`) rules in `O(label_count)` time.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DomainTrie {
    root: DomainTrieNode,
    count: usize,
}

impl DomainTrie {
    /// Inserts a domain rule pattern (`example.com`, `.example.com`, or `+.example.com`).
    pub fn insert(&mut self, raw: &str) -> Result<(), String> {
        let trimmed = raw.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return Err("empty domain entry".to_string());
        }

        let (exact_flag, sub_flag, host) = if let Some(rest) = trimmed.strip_prefix("+.") {
            (true, true, rest)
        } else if let Some(rest) = trimmed.strip_prefix('.') {
            (false, true, rest)
        } else if let Some(rest) = trimmed.strip_prefix("*.") {
            (false, true, rest)
        } else {
            (true, false, trimmed)
        };

        if host.is_empty() || host.len() > 253 {
            return Err(format!("invalid domain length in rule-set: '{raw}'"));
        }
        let lower = host.to_ascii_lowercase();
        let labels: Vec<&str> = lower.split('.').collect();
        if labels.iter().any(|l| {
            l.is_empty()
                || l.len() > 63
                || !l
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }) {
            return Err(format!("invalid domain label in rule-set: '{raw}'"));
        }

        let mut node = &mut self.root;
        for label in labels.into_iter().rev() {
            node = node.children.entry(label.to_string()).or_default();
        }
        if exact_flag {
            node.exact = true;
        }
        if sub_flag {
            node.subdomains = true;
        }
        self.count += 1;
        Ok(())
    }

    /// Returns `true` if `domain` matches any rule in the Trie.
    pub fn matches(&self, domain: &str) -> bool {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        let mut node = &self.root;
        let mut labels = norm.split('.').rev().peekable();
        while let Some(label) = labels.next() {
            let Some(next) = node.children.get(label) else {
                return false;
            };
            let has_more = labels.peek().is_some();
            if has_more {
                if next.subdomains {
                    return true;
                }
            } else if next.exact {
                return true;
            }
            node = next;
        }
        false
    }

    /// Number of domain patterns inserted.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Compact IPv4/IPv6 CIDR set with IPv4-mapped IPv6 normalization.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IpCidrSet {
    cidrs: Vec<IpCidr>,
}

impl IpCidrSet {
    pub fn insert(&mut self, cidr: IpCidr) {
        self.cidrs.push(cidr);
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            other => other,
        };
        self.cidrs.iter().any(|c| c.contains(normalized))
    }

    pub fn len(&self) -> usize {
        self.cidrs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }
}

/// Compiled in-memory representation of a rule provider.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CompiledRuleSet {
    pub behavior: Option<RuleProviderBehavior>,
    pub domains: DomainTrie,
    pub ip_cidrs: IpCidrSet,
    pub classical: Vec<RuleMatcher>,
}

impl CompiledRuleSet {
    /// Returns `true` if this rule-set contains any IP CIDR rules that may need DNS resolution.
    pub fn has_ip_rules(&self) -> bool {
        !self.ip_cidrs.is_empty() || self.classical.iter().any(|m| m.may_need_dns_resolution())
    }

    /// Evaluates this compiled rule-set against `ctx` and optional cached `resolved_ips`.
    pub fn matches(
        &self,
        ctx: &RuleEvalContext<'_>,
        resolved_ips: Option<&[IpAddr]>,
        no_resolve: bool,
    ) -> bool {
        if let TargetHost::Domain(dom) = &ctx.target.host {
            if self.domains.matches(dom) {
                return true;
            }
        }
        if !self.ip_cidrs.is_empty() {
            match &ctx.target.host {
                TargetHost::Ip(ip) => {
                    if self.ip_cidrs.contains(*ip) {
                        return true;
                    }
                }
                TargetHost::Domain(_) => {
                    if !no_resolve {
                        if let Some(ips) = resolved_ips {
                            if ips.iter().any(|ip| self.ip_cidrs.contains(*ip)) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        for matcher in &self.classical {
            if matcher.matches_sync(ctx, resolved_ips, no_resolve) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlRulePayload {
    payload: Vec<String>,
}

/// Parses raw text or YAML rule-provider bytes into a [`CompiledRuleSet`].
pub fn parse_rule_provider_payload(
    raw: &[u8],
    behavior: RuleProviderBehavior,
    format: RuleProviderFormat,
) -> Result<CompiledRuleSet, String> {
    if raw.len() > MAX_RULE_PROVIDER_BYTES {
        return Err(format!(
            "rule-provider payload {} bytes exceeds {} byte limit",
            raw.len(),
            MAX_RULE_PROVIDER_BYTES
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| "rule-provider payload must be valid UTF-8".to_string())?;

    let entries: Vec<String> = match format {
        RuleProviderFormat::Text => text
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let s = l.strip_prefix('-').map(|r| r.trim()).unwrap_or(l);
                s.trim_matches(|c| c == '\'' || c == '"').trim().to_string()
            })
            .filter(|l| !l.is_empty())
            .collect(),
        RuleProviderFormat::Yaml => {
            // Basic alias/anchor guard matching config.rs
            if text.lines().any(|l| {
                let t = l.trim_start();
                !t.starts_with('#') && (t.contains(" &") || t.contains(" *"))
            }) {
                return Err(
                    "YAML anchors/aliases are prohibited in rule-provider files".to_string()
                );
            }
            let parsed: YamlRulePayload = serde_yml::from_str(text)
                .map_err(|e| format!("invalid YAML rule-provider payload: {e}"))?;
            parsed.payload
        }
    };

    if entries.len() > MAX_RULE_PROVIDER_ENTRIES {
        return Err(format!(
            "rule-provider entry count {} exceeds limit {}",
            entries.len(),
            MAX_RULE_PROVIDER_ENTRIES
        ));
    }

    let mut compiled = CompiledRuleSet {
        behavior: Some(behavior),
        ..Default::default()
    };

    for (idx, line) in entries.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match behavior {
            RuleProviderBehavior::Domain => {
                compiled
                    .domains
                    .insert(trimmed)
                    .map_err(|e| format!("entry {}: {e}", idx + 1))?;
            }
            RuleProviderBehavior::IpCidr => {
                let cidr = IpCidr::parse(trimmed).map_err(|e| format!("entry {}: {e}", idx + 1))?;
                compiled.ip_cidrs.insert(cidr);
            }
            RuleProviderBehavior::Classical => {
                let matcher = RuleMatcher::parse_classical_entry(trimmed)
                    .map_err(|e| format!("entry {}: {e}", idx + 1))?;
                match matcher {
                    RuleMatcher::Domain(d) => {
                        compiled
                            .domains
                            .insert(&d)
                            .map_err(|e| format!("entry {}: {e}", idx + 1))?;
                    }
                    RuleMatcher::DomainSuffix(s) => {
                        compiled
                            .domains
                            .insert(&format!("+.{s}"))
                            .map_err(|e| format!("entry {}: {e}", idx + 1))?;
                    }
                    RuleMatcher::IpCidr {
                        cidr,
                        no_resolve: false,
                    } => {
                        compiled.ip_cidrs.insert(cidr);
                    }
                    other => compiled.classical.push(other),
                }
            }
        }
    }

    Ok(compiled)
}

// ============================================================================
// 2. RuleProvider Source, Controlled HTTPS Fetch & Registry
// ============================================================================

/// Configuration source for a named rule provider.
#[derive(Clone)]
pub enum RuleProviderSource {
    File {
        path: PathBuf,
    },
    Http {
        url: String,
        cache_path: Option<PathBuf>,
        interval: Duration,
        timeout: Duration,
        tls_config: Arc<rustls::ClientConfig>,
    },
}

impl std::fmt::Debug for RuleProviderSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File { path } => f.debug_struct("File").field("path", path).finish(),
            Self::Http {
                url,
                cache_path,
                interval,
                timeout,
                ..
            } => f
                .debug_struct("Http")
                .field("url", url)
                .field("cache_path", cache_path)
                .field("interval", interval)
                .field("timeout", timeout)
                .finish(),
        }
    }
}

/// A single registered rule provider holding an atomically swappable [`CompiledRuleSet`].
#[derive(Debug)]
pub struct RuleProviderEntry {
    pub name: String,
    pub behavior: RuleProviderBehavior,
    pub format: RuleProviderFormat,
    pub source: RuleProviderSource,
    compiled: RwLock<Arc<CompiledRuleSet>>,
}

impl RuleProviderEntry {
    pub fn new(
        name: String,
        behavior: RuleProviderBehavior,
        format: RuleProviderFormat,
        source: RuleProviderSource,
        initial: CompiledRuleSet,
    ) -> Self {
        Self {
            name,
            behavior,
            format,
            source,
            compiled: RwLock::new(Arc::new(initial)),
        }
    }

    /// Returns a lock-free snapshot of the currently active compiled rule set.
    pub fn snapshot(&self) -> Arc<CompiledRuleSet> {
        Arc::clone(&self.compiled.read().unwrap())
    }

    /// Atomically replaces the active compiled rule set.
    pub fn swap(&self, next: CompiledRuleSet) {
        *self.compiled.write().unwrap() = Arc::new(next);
    }
}

/// Registry of all configured `rule_providers`.
#[derive(Debug, Default)]
pub struct RuleProviderRegistry {
    providers: HashMap<String, Arc<RuleProviderEntry>>,
}

impl PartialEq for RuleProviderRegistry {
    fn eq(&self, other: &Self) -> bool {
        if self.providers.len() != other.providers.len() {
            return false;
        }
        self.providers.iter().all(|(k, v)| {
            other.providers.get(k).is_some_and(|ov| {
                v.behavior == ov.behavior && v.format == ov.format && v.snapshot() == ov.snapshot()
            })
        })
    }
}
impl Eq for RuleProviderRegistry {}

impl RuleProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, entry: RuleProviderEntry) {
        self.providers.insert(entry.name.clone(), Arc::new(entry));
    }

    pub fn contains(&self, name: &str) -> bool {
        self.providers.contains_key(name)
    }

    pub fn get(&self, name: &str) -> Option<Arc<RuleProviderEntry>> {
        self.providers.get(name).cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    /// Performs a one-shot HTTPS refresh of all `type: http` providers.
    /// Failures are logged and preserve the previously loaded snapshot.
    pub async fn refresh_http_providers(&self, resolver: &Arc<Resolver>) {
        for entry in self.providers.values() {
            if let Err(e) = refresh_single_provider(entry, resolver).await {
                warn!(
                    provider = %entry.name,
                    error = %e,
                    "rule-provider refresh failed; retaining previous snapshot"
                );
            }
        }
    }

    /// Spawns periodic background refresh tasks for all `type: http` providers.
    pub fn spawn_refresh_tasks(
        self: &Arc<Self>,
        shutdown_rx: watch::Receiver<bool>,
        resolver: Arc<Resolver>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::new();
        for entry in self.providers.values() {
            let interval = match &entry.source {
                RuleProviderSource::Http { interval, .. } => *interval,
                RuleProviderSource::File { .. } => continue,
            };
            let entry = Arc::clone(entry);
            let resolver = Arc::clone(&resolver);
            let mut rx = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    match refresh_single_provider(&entry, &resolver).await {
                        Ok(true) => {
                            info!(provider = %entry.name, "refreshed HTTPS rule-provider");
                        }
                        Ok(false) => {}
                        Err(e) => {
                            warn!(
                                provider = %entry.name,
                                error = %e,
                                "HTTPS rule-provider refresh failed; keeping previous snapshot"
                            );
                        }
                    }
                    let _ = tokio::time::timeout(interval, rx.changed()).await;
                    if *rx.borrow() {
                        break;
                    }
                }
            }));
        }
        handles
    }
}

/// Validates an `https://` URL and extracts `(host, port, path_and_query)`.
pub fn parse_https_provider_url(url: &str) -> Result<(String, u16, String), String> {
    let stripped = url
        .strip_prefix("https://")
        .ok_or_else(|| "HTTP rule-provider URL must start with https://".to_string())?;
    if stripped.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("rule-provider URL cannot contain whitespace or control chars".to_string());
    }
    let (authority, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid authority in rule-provider URL".to_string());
    }
    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| "missing ']' in IPv6 URL host".to_string())?;
        let ip_str = &authority[1..close];
        let rest = &authority[close + 1..];
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "invalid port in rule-provider URL".to_string())?
        } else if rest.is_empty() {
            443
        } else {
            return Err("malformed IPv6 authority in rule-provider URL".to_string());
        };
        (ip_str.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| "invalid port in rule-provider URL".to_string())?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() || port == 0 {
        return Err("empty host or port 0 in rule-provider URL".to_string());
    }
    Ok((host, port, path.to_string()))
}

async fn refresh_single_provider(
    entry: &RuleProviderEntry,
    resolver: &Arc<Resolver>,
) -> Result<bool, Error> {
    let RuleProviderSource::Http {
        url,
        cache_path,
        timeout,
        tls_config,
        ..
    } = &entry.source
    else {
        return Ok(false);
    };

    let body =
        fetch_https_bounded(url, *timeout, Arc::clone(tls_config), Arc::clone(resolver)).await?;
    let compiled = parse_rule_provider_payload(&body, entry.behavior, entry.format)
        .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;

    // Atomic cache write if cache_path is configured
    if let Some(path) = cache_path {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, &body).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }

    entry.swap(compiled);
    debug!(provider = %entry.name, bytes = body.len(), "swapped compiled rule-provider snapshot");
    Ok(true)
}

async fn fetch_https_bounded(
    url: &str,
    timeout: Duration,
    tls_config: Arc<rustls::ClientConfig>,
    resolver: Arc<Resolver>,
) -> Result<Vec<u8>, Error> {
    let (host, port, path) =
        parse_https_provider_url(url).map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    let deadline = Instant::now() + timeout;

    let target: TargetAddr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
    .parse()
    .map_err(|e| Error::new(ErrorKind::InvalidInput, format!("{e}")))?;

    let server_name = match &target.host {
        TargetHost::Domain(d) => ServerName::try_from(d.clone())
            .map_err(|e| Error::new(ErrorKind::InvalidInput, format!("{e}")))?,
        TargetHost::Ip(ip) => ServerName::IpAddress((*ip).into()),
    };

    let tcp = DirectDialer::new(deadline.saturating_duration_since(Instant::now()))
        .with_resolver(resolver, ResolvePurpose::Bootstrap)
        .dial(&target)
        .await?;

    let connector = TlsConnector::from(tls_config);
    let mut tls = tokio::time::timeout_at(deadline, connector.connect(server_name, tcp))
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::TimedOut,
                "HTTPS rule-provider TLS handshake timed out",
            )
        })??;

    let host_hdr = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Yachiyo/0.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout_at(deadline, tls.write_all(req.as_bytes()))
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::TimedOut,
                "HTTPS rule-provider request write timed out",
            )
        })??;
    tokio::time::timeout_at(deadline, tls.flush())
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "HTTPS rule-provider flush timed out"))??;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = tokio::time::timeout_at(deadline, tls.read(&mut chunk))
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "HTTPS rule-provider read timed out"))??;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_RULE_PROVIDER_BYTES + 16_384 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "HTTPS rule-provider response exceeded 8 MiB limit",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    }

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "malformed HTTP response headers"))?;
    let hdr_str = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| Error::new(ErrorKind::InvalidData, "non-UTF8 HTTP response headers"))?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("HTTPS rule-provider returned HTTP {status_code}"),
        ));
    }
    let is_chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let body_slice = &raw[hdr_end + 4..];
    if is_chunked {
        decode_http_chunked(body_slice)
    } else {
        Ok(body_slice.to_vec())
    }
}

fn decode_http_chunked(mut data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    loop {
        let crlf = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "truncated chunked size line"))?;
        let size_str = std::str::from_utf8(&data[..crlf])
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid chunked size"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid hex chunk size"))?;
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(Error::new(ErrorKind::InvalidData, "truncated chunk body"));
        }
        if out.len() + size > MAX_RULE_PROVIDER_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "chunked rule-provider exceeded 8 MiB limit",
            ));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

/// Reads and compiles a local rule-provider file with size enforcement.
pub fn load_local_rule_provider_file(
    path: &Path,
    behavior: RuleProviderBehavior,
    format: RuleProviderFormat,
) -> Result<CompiledRuleSet, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("failed to stat rule-provider '{}': {e}", path.display()))?;
    if meta.len() as usize > MAX_RULE_PROVIDER_BYTES {
        return Err(format!(
            "rule-provider file '{}' ({} bytes) exceeds {} byte limit",
            path.display(),
            meta.len(),
            MAX_RULE_PROVIDER_BYTES
        ));
    }
    let raw = std::fs::read(path)
        .map_err(|e| format!("failed to read rule-provider '{}': {e}", path.display()))?;
    parse_rule_provider_payload(&raw, behavior, format)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_trie_exact_suffix_and_subdomain() {
        let mut trie = DomainTrie::default();
        trie.insert("exact.example.org").unwrap();
        trie.insert("+.suffix.example.org").unwrap();
        trie.insert(".subonly.example.org").unwrap();

        assert!(trie.matches("exact.example.org"));
        assert!(!trie.matches("a.exact.example.org"));

        assert!(trie.matches("suffix.example.org"));
        assert!(trie.matches("a.b.suffix.example.org"));
        assert!(!trie.matches("badsuffix.example.org"));

        assert!(!trie.matches("subonly.example.org"));
        assert!(trie.matches("x.subonly.example.org"));
    }

    #[test]
    fn test_parse_text_and_yaml_providers() {
        let txt = b"# comment\n+.ads.example.com\nexact.example.net\n";
        let compiled = parse_rule_provider_payload(
            txt,
            RuleProviderBehavior::Domain,
            RuleProviderFormat::Text,
        )
        .unwrap();
        assert!(compiled.domains.matches("sub.ads.example.com"));
        assert!(compiled.domains.matches("exact.example.net"));
        assert!(!compiled.domains.matches("other.example.net"));

        let yaml = b"payload:\n  - 192.0.2.0/24\n  - 2001:db8::/32\n";
        let compiled_ip = parse_rule_provider_payload(
            yaml,
            RuleProviderBehavior::IpCidr,
            RuleProviderFormat::Yaml,
        )
        .unwrap();
        assert!(compiled_ip.ip_cidrs.contains("192.0.2.42".parse().unwrap()));
        assert!(
            compiled_ip
                .ip_cidrs
                .contains("2001:db8::1".parse().unwrap())
        );
        assert!(
            !compiled_ip
                .ip_cidrs
                .contains("198.51.100.1".parse().unwrap())
        );
    }

    #[test]
    fn test_https_provider_url_rejects_plaintext_http() {
        assert!(parse_https_provider_url("http://example.org/rules.txt").is_err());
        let (h, p, path) =
            parse_https_provider_url("https://rules.example.org:8443/lists/domain.txt").unwrap();
        assert_eq!(h, "rules.example.org");
        assert_eq!(p, 8443);
        assert_eq!(path, "/lists/domain.txt");
    }
}
