// SPDX-License-Identifier: AGPL-3.0-only

//! Sequential rule evaluation, domain matching, and IPv4/IPv6 CIDR matching.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use tracing::debug;

use crate::address::{TargetAddr, TargetHost};
use crate::context::Network;
use crate::resolver::{ResolvePurpose, Resolver};
use crate::ruleset::RuleProviderRegistry;

const MAX_COMPOSITE_DEPTH: usize = 8;
const MAX_COMPOSITE_SUBRULES: usize = 32;

/// Routing action selected by a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Policy {
    Direct,
    Reject,
    RejectDrop,
    Outbound(String),
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => write!(f, "DIRECT"),
            Self::Reject => write!(f, "REJECT"),
            Self::RejectDrop => write!(f, "REJECT-DROP"),
            Self::Outbound(name) => write!(f, "{name}"),
        }
    }
}

impl FromStr for Policy {
    type Err = RuleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        match trimmed {
            "DIRECT" => Ok(Self::Direct),
            "REJECT" => Ok(Self::Reject),
            "REJECT-DROP" => Ok(Self::RejectDrop),
            other
                if !other.is_empty()
                    && other
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') =>
            {
                Ok(Self::Outbound(other.to_string()))
            }
            other => Err(RuleError::UnknownPolicy(other.to_string())),
        }
    }
}

/// Inclusive port or port range (`1..=65535`) used by `DST-PORT` and `SRC-PORT` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    /// Parses either a single port (`"443"`) or an inclusive range (`"8000-8080"`).
    pub fn parse(s: &str) -> Result<Self, RuleError> {
        let s = s.trim();
        if let Some((a, b)) = s.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| RuleError::InvalidPort(s.to_string()))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| RuleError::InvalidPort(s.to_string()))?;
            if start == 0 || end == 0 || start > end {
                return Err(RuleError::InvalidPort(s.to_string()));
            }
            Ok(Self { start, end })
        } else {
            let port: u16 = s
                .parse()
                .map_err(|_| RuleError::InvalidPort(s.to_string()))?;
            if port == 0 {
                return Err(RuleError::InvalidPort(s.to_string()));
            }
            Ok(Self {
                start: port,
                end: port,
            })
        }
    }

    /// Returns `true` if `port` lies within `[start, end]`.
    #[inline]
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

/// Metadata passed into [`RuleSet::evaluate_context`].
#[derive(Debug, Clone, Copy)]
pub struct RuleEvalContext<'a> {
    pub target: &'a TargetAddr,
    pub network: Network,
    pub src_addr: Option<SocketAddr>,
}

impl<'a> RuleEvalContext<'a> {
    /// Creates a rule evaluation context for TCP or UDP traffic.
    pub fn new(target: &'a TargetAddr, network: Network, src_addr: Option<SocketAddr>) -> Self {
        Self {
            target,
            network,
            src_addr,
        }
    }
}

/// An IPv4 or IPv6 CIDR network range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpCidr {
    /// Parses a CIDR string like `192.0.2.0/24` or `2001:db8::/32`.
    pub fn parse(s: &str) -> Result<Self, RuleError> {
        let s = s.trim();
        let (addr_str, prefix_str) = s
            .split_once('/')
            .ok_or_else(|| RuleError::InvalidCidr(format!("{s}: missing '/prefix'")))?;

        let ip: IpAddr = addr_str
            .parse()
            .map_err(|_| RuleError::InvalidCidr(format!("{s}: invalid IP address")))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| RuleError::InvalidCidr(format!("{s}: invalid prefix length")))?;

        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(RuleError::InvalidCidr(format!(
                        "{s}: IPv4 prefix length {prefix} > 32"
                    )));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(RuleError::InvalidCidr(format!(
                        "{s}: IPv6 prefix length {prefix} > 128"
                    )));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    prefix,
                })
            }
        }
    }

    /// Returns `true` if `ip` falls within this CIDR range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                let mask = if *prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - *prefix)
                };
                (u32::from(v4) & mask) == *network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                let mask = if *prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - *prefix)
                };
                (u128::from(v6) & mask) == *network
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = RuleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { network, prefix } => write!(f, "{}/{prefix}", Ipv4Addr::from(*network)),
            Self::V6 { network, prefix } => write!(f, "{}/{prefix}", Ipv6Addr::from(*network)),
        }
    }
}

/// Errors encountered while parsing or validating rules.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuleError {
    #[error("empty rule line")]
    EmptyRule,
    #[error("invalid rule syntax: {0}")]
    InvalidSyntax(String),
    #[error("unknown rule type: {0}")]
    UnknownRuleType(String),
    #[error(
        "unknown policy '{0}' (expected DIRECT, REJECT, REJECT-DROP, or a valid outbound name)"
    )]
    UnknownPolicy(String),
    #[error("invalid domain pattern: {0}")]
    InvalidDomain(String),
    #[error("invalid domain keyword: {0}")]
    InvalidKeyword(String),
    #[error("invalid CIDR: {0}")]
    InvalidCidr(String),
    #[error("invalid network '{0}' (expected tcp or udp)")]
    InvalidNetwork(String),
    #[error("invalid port or port range: {0}")]
    InvalidPort(String),
    #[error("rules list cannot be empty")]
    EmptyRuleSet,
    #[error("MATCH rule may only appear as the final rule (found at index {0})")]
    MatchNotLast(usize),
    #[error("rules list must end with an explicit MATCH,<POLICY> default rule")]
    MissingFinalMatch,
}

/// Policy-free rule condition used inside composite rules (`AND` / `OR` / `NOT`)
/// and `classical` rule-providers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    IpCidr { cidr: IpCidr, no_resolve: bool },
    SrcIpCidr(IpCidr),
    Network(Network),
    DstPort(PortRange),
    SrcPort(PortRange),
    RuleSet { provider: String, no_resolve: bool },
    And(Vec<RuleMatcher>),
    Or(Vec<RuleMatcher>),
    Not(Box<RuleMatcher>),
}

impl RuleMatcher {
    /// Parses a classical rule-provider entry (policy-free rule expression).
    pub fn parse_classical_entry(expr: &str) -> Result<Self, RuleError> {
        Self::parse_inner(expr, 1)
    }

    fn parse_inner(expr: &str, depth: usize) -> Result<Self, RuleError> {
        if depth > MAX_COMPOSITE_DEPTH {
            return Err(RuleError::InvalidSyntax(format!(
                "composite rule nesting depth exceeds maximum of {MAX_COMPOSITE_DEPTH}"
            )));
        }
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err(RuleError::EmptyRule);
        }

        // Handle composite prefixes before naive comma splitting
        if let Some(rest) = trimmed.strip_prefix("AND,") {
            let subs = parse_composite_sublist(rest, depth + 1)?;
            if subs.len() < 2 {
                return Err(RuleError::InvalidSyntax(
                    "AND matcher requires at least 2 sub-rules".to_string(),
                ));
            }
            return Ok(Self::And(subs));
        }
        if let Some(rest) = trimmed.strip_prefix("OR,") {
            let subs = parse_composite_sublist(rest, depth + 1)?;
            if subs.len() < 2 {
                return Err(RuleError::InvalidSyntax(
                    "OR matcher requires at least 2 sub-rules".to_string(),
                ));
            }
            return Ok(Self::Or(subs));
        }
        if let Some(rest) = trimmed.strip_prefix("NOT,") {
            let subs = parse_composite_sublist(rest, depth + 1)?;
            if subs.len() != 1 {
                return Err(RuleError::InvalidSyntax(
                    "NOT matcher requires exactly 1 sub-rule".to_string(),
                ));
            }
            return Ok(Self::Not(Box::new(subs.into_iter().next().unwrap())));
        }

        let parts: Vec<&str> = trimmed.split(',').map(|p| p.trim()).collect();
        match parts[0] {
            "DOMAIN" => {
                if parts.len() != 2 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "DOMAIN matcher requires 2 fields: {trimmed}"
                    )));
                }
                Ok(Self::Domain(normalize_domain(parts[1])?))
            }
            "DOMAIN-SUFFIX" => {
                if parts.len() != 2 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "DOMAIN-SUFFIX matcher requires 2 fields: {trimmed}"
                    )));
                }
                Ok(Self::DomainSuffix(normalize_domain(parts[1])?))
            }
            "DOMAIN-KEYWORD" => {
                if parts.len() != 2 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "DOMAIN-KEYWORD matcher requires 2 fields: {trimmed}"
                    )));
                }
                let kw = parts[1].trim();
                if kw.is_empty()
                    || kw.len() > 253
                    || kw.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(RuleError::InvalidKeyword(parts[1].to_string()));
                }
                Ok(Self::DomainKeyword(kw.to_ascii_lowercase()))
            }
            "IP-CIDR" | "IP-CIDR6" => {
                if parts.len() != 2 && parts.len() != 3 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "IP-CIDR matcher requires 2 or 3 fields: {trimmed}"
                    )));
                }
                let cidr = IpCidr::parse(parts[1])?;
                let no_resolve = match parts.get(2).copied() {
                    None => false,
                    Some("no-resolve") => true,
                    Some(other) => {
                        return Err(RuleError::InvalidSyntax(format!(
                            "unknown IP-CIDR option '{other}'"
                        )));
                    }
                };
                Ok(Self::IpCidr { cidr, no_resolve })
            }
            "SRC-IP-CIDR" => {
                if parts.len() != 2 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "SRC-IP-CIDR matcher requires 2 fields: {trimmed}"
                    )));
                }
                Ok(Self::SrcIpCidr(IpCidr::parse(parts[1])?))
            }
            "NETWORK" => {
                if parts.len() != 2 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "NETWORK matcher requires 2 fields: {trimmed}"
                    )));
                }
                let net = match parts[1].to_ascii_lowercase().as_str() {
                    "tcp" => Network::Tcp,
                    "udp" => Network::Udp,
                    other => return Err(RuleError::InvalidNetwork(other.to_string())),
                };
                Ok(Self::Network(net))
            }
            "DST-PORT" => {
                if parts.len() != 2 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "DST-PORT matcher requires 2 fields: {trimmed}"
                    )));
                }
                Ok(Self::DstPort(PortRange::parse(parts[1])?))
            }
            "SRC-PORT" => {
                if parts.len() != 2 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "SRC-PORT matcher requires 2 fields: {trimmed}"
                    )));
                }
                Ok(Self::SrcPort(PortRange::parse(parts[1])?))
            }
            "RULE-SET" => {
                if parts.len() != 2 && parts.len() != 3 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "RULE-SET matcher requires 2 or 3 fields: {trimmed}"
                    )));
                }
                let provider = validate_provider_name(parts[1])?;
                let no_resolve = match parts.get(2).copied() {
                    None => false,
                    Some("no-resolve") => true,
                    Some(other) => {
                        return Err(RuleError::InvalidSyntax(format!(
                            "unknown RULE-SET option '{other}'"
                        )));
                    }
                };
                Ok(Self::RuleSet {
                    provider,
                    no_resolve,
                })
            }
            other => Err(RuleError::UnknownRuleType(other.to_string())),
        }
    }

    /// Collects all `RULE-SET` provider names referenced by this matcher.
    pub fn collect_providers(&self, out: &mut Vec<String>) {
        match self {
            Self::RuleSet { provider, .. } => out.push(provider.clone()),
            Self::And(subs) | Self::Or(subs) => {
                for s in subs {
                    s.collect_providers(out);
                }
            }
            Self::Not(sub) => sub.collect_providers(out),
            _ => {}
        }
    }

    /// Returns `true` if this matcher may require DNS resolution on a domain target.
    pub fn may_need_dns_resolution(&self) -> bool {
        match self {
            Self::IpCidr { no_resolve, .. } => !no_resolve,
            Self::RuleSet { no_resolve, .. } => !no_resolve,
            Self::And(subs) | Self::Or(subs) => subs.iter().any(|s| s.may_need_dns_resolution()),
            Self::Not(sub) => sub.may_need_dns_resolution(),
            _ => false,
        }
    }

    /// Evaluates this matcher synchronously using already-resolved IPs (if any).
    pub fn matches_sync(
        &self,
        ctx: &RuleEvalContext<'_>,
        resolved_ips: Option<&[IpAddr]>,
        parent_no_resolve: bool,
    ) -> bool {
        self.matches_with_providers(ctx, resolved_ips, parent_no_resolve, None)
    }

    fn matches_with_providers(
        &self,
        ctx: &RuleEvalContext<'_>,
        resolved_ips: Option<&[IpAddr]>,
        parent_no_resolve: bool,
        providers: Option<&RuleProviderRegistry>,
    ) -> bool {
        match self {
            Self::Domain(pattern) => match &ctx.target.host {
                TargetHost::Domain(dom) => normalize_domain_for_match(dom) == *pattern,
                TargetHost::Ip(_) => false,
            },
            Self::DomainSuffix(suffix) => match &ctx.target.host {
                TargetHost::Domain(dom) => {
                    domain_matches_suffix(&normalize_domain_for_match(dom), suffix)
                }
                TargetHost::Ip(_) => false,
            },
            Self::DomainKeyword(kw) => match &ctx.target.host {
                TargetHost::Domain(dom) => normalize_domain_for_match(dom).contains(kw.as_str()),
                TargetHost::Ip(_) => false,
            },
            Self::IpCidr { cidr, no_resolve } => match &ctx.target.host {
                TargetHost::Ip(ip) => cidr_matches_ip(cidr, *ip),
                TargetHost::Domain(_) => {
                    if *no_resolve || parent_no_resolve {
                        false
                    } else {
                        resolved_ips
                            .is_some_and(|ips| ips.iter().any(|ip| cidr_matches_ip(cidr, *ip)))
                    }
                }
            },
            Self::SrcIpCidr(cidr) => ctx
                .src_addr
                .is_some_and(|src| cidr_matches_ip(cidr, src.ip())),
            Self::Network(net) => ctx.network == *net,
            Self::DstPort(range) => range.contains(ctx.target.port),
            Self::SrcPort(range) => ctx.src_addr.is_some_and(|src| range.contains(src.port())),
            Self::RuleSet {
                provider,
                no_resolve,
            } => providers
                .and_then(|reg| reg.get(provider))
                .is_some_and(|entry| {
                    entry
                        .snapshot()
                        .matches(ctx, resolved_ips, *no_resolve || parent_no_resolve)
                }),
            Self::And(subs) => subs
                .iter()
                .all(|s| s.matches_with_providers(ctx, resolved_ips, parent_no_resolve, providers)),
            Self::Or(subs) => subs
                .iter()
                .any(|s| s.matches_with_providers(ctx, resolved_ips, parent_no_resolve, providers)),
            Self::Not(sub) => {
                !sub.matches_with_providers(ctx, resolved_ips, parent_no_resolve, providers)
            }
        }
    }
}

impl fmt::Display for RuleMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(p) => write!(f, "DOMAIN,{p}"),
            Self::DomainSuffix(s) => write!(f, "DOMAIN-SUFFIX,{s}"),
            Self::DomainKeyword(k) => write!(f, "DOMAIN-KEYWORD,{k}"),
            Self::IpCidr { cidr, no_resolve } => {
                if *no_resolve {
                    write!(f, "IP-CIDR,{cidr},no-resolve")
                } else {
                    write!(f, "IP-CIDR,{cidr}")
                }
            }
            Self::SrcIpCidr(c) => write!(f, "SRC-IP-CIDR,{c}"),
            Self::Network(n) => write!(
                f,
                "NETWORK,{}",
                match n {
                    Network::Tcp => "tcp",
                    Network::Udp => "udp",
                }
            ),
            Self::DstPort(r) => write!(f, "DST-PORT,{r}"),
            Self::SrcPort(r) => write!(f, "SRC-PORT,{r}"),
            Self::RuleSet {
                provider,
                no_resolve,
            } => {
                if *no_resolve {
                    write!(f, "RULE-SET,{provider},no-resolve")
                } else {
                    write!(f, "RULE-SET,{provider}")
                }
            }
            Self::And(subs) => {
                let inner: Vec<String> = subs.iter().map(|s| format!("({s})")).collect();
                write!(f, "AND,({})", inner.join(","))
            }
            Self::Or(subs) => {
                let inner: Vec<String> = subs.iter().map(|s| format!("({s})")).collect();
                write!(f, "OR,({})", inner.join(","))
            }
            Self::Not(sub) => write!(f, "NOT,(({sub}))"),
        }
    }
}

fn validate_provider_name(raw: &str) -> Result<String, RuleError> {
    let name = raw.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(RuleError::InvalidSyntax(format!(
            "invalid rule-provider name '{raw}'"
        )));
    }
    Ok(name.to_string())
}

/// Splits a balanced outer parenthesized list `((A),(B),(C))` into its inner `RuleMatcher`s.
fn parse_composite_sublist(raw: &str, depth: usize) -> Result<Vec<RuleMatcher>, RuleError> {
    let s = raw.trim();
    if !s.starts_with('(') || !s.ends_with(')') {
        return Err(RuleError::InvalidSyntax(format!(
            "composite rule condition must be enclosed in parentheses: {raw}"
        )));
    }
    let inner = &s[1..s.len() - 1];
    let mut subs = Vec::new();
    let mut paren_depth = 0usize;
    let mut start = None;

    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' => {
                if paren_depth == 0 {
                    start = Some(idx + 1);
                }
                paren_depth += 1;
            }
            ')' => {
                if paren_depth == 0 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "unbalanced ')' in composite rule: {raw}"
                    )));
                }
                paren_depth -= 1;
                if paren_depth == 0 {
                    let s_idx = start.take().unwrap();
                    if subs.len() >= MAX_COMPOSITE_SUBRULES {
                        return Err(RuleError::InvalidSyntax(format!(
                            "composite rule exceeds maximum of {MAX_COMPOSITE_SUBRULES} sub-rules"
                        )));
                    }
                    subs.push(RuleMatcher::parse_inner(&inner[s_idx..idx], depth)?);
                }
            }
            ',' | ' ' | '\t' if paren_depth == 0 => {}
            _ if paren_depth == 0 => {
                return Err(RuleError::InvalidSyntax(format!(
                    "unexpected character '{ch}' outside sub-rule parentheses: {raw}"
                )));
            }
            _ => {}
        }
    }

    if paren_depth != 0 {
        return Err(RuleError::InvalidSyntax(format!(
            "unclosed '(' in composite rule: {raw}"
        )));
    }
    Ok(subs)
}

/// Splits `(<expr>),<policy>` at the comma immediately following the matching closing `)`.
fn split_composite_rule_and_policy(rest: &str) -> Result<(&str, &str), RuleError> {
    let s = rest.trim();
    if !s.starts_with('(') {
        return Err(RuleError::InvalidSyntax(format!(
            "composite rule must start with '(': {rest}"
        )));
    }
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let expr = &s[..=idx];
                    let after = s[idx + 1..].trim();
                    let policy = after.strip_prefix(',').ok_or_else(|| {
                        RuleError::InvalidSyntax(format!(
                            "composite rule missing trailing ',<POLICY>': {rest}"
                        ))
                    })?;
                    return Ok((expr, policy.trim()));
                }
            }
            _ => {}
        }
    }
    Err(RuleError::InvalidSyntax(format!(
        "unclosed '(' in composite rule: {rest}"
    )))
}

/// A single routing rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// Exact domain match (case-insensitive, trailing dot normalized).
    Domain { pattern: String, policy: Policy },
    /// Domain suffix match on DNS label boundary.
    DomainSuffix { suffix: String, policy: Policy },
    /// Case-insensitive substring match against the target domain name.
    DomainKeyword { keyword: String, policy: Policy },
    /// IPv4 or IPv6 destination CIDR match.
    IpCidr {
        cidr: IpCidr,
        no_resolve: bool,
        policy: Policy,
    },
    /// Inbound client source IPv4/IPv6 CIDR match (never triggers DNS).
    SrcIpCidr { cidr: IpCidr, policy: Policy },
    /// Transport network match (`tcp` or `udp`).
    Network { network: Network, policy: Policy },
    /// Destination port or inclusive port range match (`1..=65535`).
    DstPort { range: PortRange, policy: Policy },
    /// Source port or inclusive port range match (`1..=65535`).
    SrcPort { range: PortRange, policy: Policy },
    /// Named rule-provider match (`RULE-SET,<provider>,<policy>[,no-resolve]`).
    RuleSet {
        provider: String,
        no_resolve: bool,
        policy: Policy,
    },
    /// Composite logical AND rule (`AND,((...),(...)),<policy>`).
    And {
        sub_rules: Vec<RuleMatcher>,
        policy: Policy,
    },
    /// Composite logical OR rule (`OR,((...),(...)),<policy>`).
    Or {
        sub_rules: Vec<RuleMatcher>,
        policy: Policy,
    },
    /// Composite logical NOT rule (`NOT,((...)),<policy>`).
    Not {
        sub_rule: Box<RuleMatcher>,
        policy: Policy,
    },
    /// Explicit catch-all default rule (must be last).
    Match { policy: Policy },
}

impl Rule {
    /// Parses a rule expression such as:
    /// - `DOMAIN,example.com,REJECT`
    /// - `DOMAIN-SUFFIX,example.com,DIRECT`
    /// - `DOMAIN-KEYWORD,google,PROXY`
    /// - `IP-CIDR,192.0.2.0/24,REJECT[,no-resolve]`
    /// - `SRC-IP-CIDR,127.0.0.1/32,DIRECT`
    /// - `NETWORK,udp,REJECT-DROP`
    /// - `DST-PORT,443,PROXY` or `DST-PORT,8000-8080,DIRECT`
    /// - `SRC-PORT,10000-65535,DIRECT`
    /// - `MATCH,DIRECT`
    pub fn parse(line: &str) -> Result<Self, RuleError> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(RuleError::EmptyRule);
        }

        // Composite rules contain commas inside parenthesized sub-rules; parse before splitting.
        if let Some(rest) = trimmed.strip_prefix("AND,") {
            let (expr, pol_str) = split_composite_rule_and_policy(rest)?;
            let sub_rules = parse_composite_sublist(expr, 1)?;
            if sub_rules.len() < 2 {
                return Err(RuleError::InvalidSyntax(
                    "AND rule requires at least 2 sub-rules".to_string(),
                ));
            }
            let policy = Policy::from_str(pol_str)?;
            return Ok(Self::And { sub_rules, policy });
        }
        if let Some(rest) = trimmed.strip_prefix("OR,") {
            let (expr, pol_str) = split_composite_rule_and_policy(rest)?;
            let sub_rules = parse_composite_sublist(expr, 1)?;
            if sub_rules.len() < 2 {
                return Err(RuleError::InvalidSyntax(
                    "OR rule requires at least 2 sub-rules".to_string(),
                ));
            }
            let policy = Policy::from_str(pol_str)?;
            return Ok(Self::Or { sub_rules, policy });
        }
        if let Some(rest) = trimmed.strip_prefix("NOT,") {
            let (expr, pol_str) = split_composite_rule_and_policy(rest)?;
            let sub_rules = parse_composite_sublist(expr, 1)?;
            if sub_rules.len() != 1 {
                return Err(RuleError::InvalidSyntax(
                    "NOT rule requires exactly 1 sub-rule".to_string(),
                ));
            }
            let policy = Policy::from_str(pol_str)?;
            return Ok(Self::Not {
                sub_rule: Box::new(sub_rules.into_iter().next().unwrap()),
                policy,
            });
        }

        let parts: Vec<&str> = trimmed.split(',').map(|p| p.trim()).collect();
        let kind = parts[0];

        match kind {
            "DOMAIN" => {
                if parts.len() != 3 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "DOMAIN rule requires 3 fields (DOMAIN,<host>,<policy>): {trimmed}"
                    )));
                }
                let pattern = normalize_domain(parts[1])?;
                let policy = Policy::from_str(parts[2])?;
                Ok(Self::Domain { pattern, policy })
            }
            "DOMAIN-SUFFIX" => {
                if parts.len() != 3 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "DOMAIN-SUFFIX rule requires 3 fields (DOMAIN-SUFFIX,<suffix>,<policy>): {trimmed}"
                    )));
                }
                let suffix = normalize_domain(parts[1])?;
                let policy = Policy::from_str(parts[2])?;
                Ok(Self::DomainSuffix { suffix, policy })
            }
            "DOMAIN-KEYWORD" => {
                if parts.len() != 3 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "DOMAIN-KEYWORD rule requires 3 fields (DOMAIN-KEYWORD,<keyword>,<policy>): {trimmed}"
                    )));
                }
                let kw = parts[1].trim();
                if kw.is_empty()
                    || kw.len() > 253
                    || kw.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(RuleError::InvalidKeyword(parts[1].to_string()));
                }
                let policy = Policy::from_str(parts[2])?;
                Ok(Self::DomainKeyword {
                    keyword: kw.to_ascii_lowercase(),
                    policy,
                })
            }
            "IP-CIDR" => {
                if parts.len() != 3 && parts.len() != 4 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "IP-CIDR rule requires 3 or 4 fields (IP-CIDR,<cidr>,<policy>[,no-resolve]): {trimmed}"
                    )));
                }
                let cidr = IpCidr::parse(parts[1])?;
                let policy = Policy::from_str(parts[2])?;
                let no_resolve = match parts.get(3).copied() {
                    None => false,
                    Some("no-resolve") => true,
                    Some(other) => {
                        return Err(RuleError::InvalidSyntax(format!(
                            "unknown IP-CIDR option '{other}' (expected 'no-resolve')"
                        )));
                    }
                };
                Ok(Self::IpCidr {
                    cidr,
                    no_resolve,
                    policy,
                })
            }
            "SRC-IP-CIDR" => {
                if parts.len() != 3 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "SRC-IP-CIDR rule requires 3 fields (SRC-IP-CIDR,<cidr>,<policy>): {trimmed}"
                    )));
                }
                let cidr = IpCidr::parse(parts[1])?;
                let policy = Policy::from_str(parts[2])?;
                Ok(Self::SrcIpCidr { cidr, policy })
            }
            "NETWORK" => {
                if parts.len() != 3 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "NETWORK rule requires 3 fields (NETWORK,<tcp|udp>,<policy>): {trimmed}"
                    )));
                }
                let network = match parts[1].to_ascii_lowercase().as_str() {
                    "tcp" => Network::Tcp,
                    "udp" => Network::Udp,
                    other => return Err(RuleError::InvalidNetwork(other.to_string())),
                };
                let policy = Policy::from_str(parts[2])?;
                Ok(Self::Network { network, policy })
            }
            "DST-PORT" => {
                if parts.len() != 3 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "DST-PORT rule requires 3 fields (DST-PORT,<port|start-end>,<policy>): {trimmed}"
                    )));
                }
                let range = PortRange::parse(parts[1])?;
                let policy = Policy::from_str(parts[2])?;
                Ok(Self::DstPort { range, policy })
            }
            "SRC-PORT" => {
                if parts.len() != 3 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "SRC-PORT rule requires 3 fields (SRC-PORT,<port|start-end>,<policy>): {trimmed}"
                    )));
                }
                let range = PortRange::parse(parts[1])?;
                let policy = Policy::from_str(parts[2])?;
                Ok(Self::SrcPort { range, policy })
            }
            "RULE-SET" => {
                if parts.len() != 3 && parts.len() != 4 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "RULE-SET rule requires 3 or 4 fields (RULE-SET,<provider>,<policy>[,no-resolve]): {trimmed}"
                    )));
                }
                let provider = validate_provider_name(parts[1])?;
                let policy = Policy::from_str(parts[2])?;
                let no_resolve = match parts.get(3).copied() {
                    None => false,
                    Some("no-resolve") => true,
                    Some(other) => {
                        return Err(RuleError::InvalidSyntax(format!(
                            "unknown RULE-SET option '{other}' (expected 'no-resolve')"
                        )));
                    }
                };
                Ok(Self::RuleSet {
                    provider,
                    no_resolve,
                    policy,
                })
            }
            "MATCH" => {
                if parts.len() != 2 {
                    return Err(RuleError::InvalidSyntax(format!(
                        "MATCH rule requires 2 fields (MATCH,<policy>): {trimmed}"
                    )));
                }
                let policy = Policy::from_str(parts[1])?;
                Ok(Self::Match { policy })
            }
            other => Err(RuleError::UnknownRuleType(other.to_string())),
        }
    }

    /// Returns the policy of this rule.
    pub fn policy(&self) -> &Policy {
        match self {
            Self::Domain { policy, .. }
            | Self::DomainSuffix { policy, .. }
            | Self::DomainKeyword { policy, .. }
            | Self::IpCidr { policy, .. }
            | Self::SrcIpCidr { policy, .. }
            | Self::Network { policy, .. }
            | Self::DstPort { policy, .. }
            | Self::SrcPort { policy, .. }
            | Self::RuleSet { policy, .. }
            | Self::And { policy, .. }
            | Self::Or { policy, .. }
            | Self::Not { policy, .. }
            | Self::Match { policy } => policy,
        }
    }

    /// Appends all `RULE-SET` provider names referenced by this rule (including nested composite rules).
    pub fn referenced_providers(&self, out: &mut Vec<String>) {
        match self {
            Self::RuleSet { provider, .. } => out.push(provider.clone()),
            Self::And { sub_rules, .. } | Self::Or { sub_rules, .. } => {
                for s in sub_rules {
                    s.collect_providers(out);
                }
            }
            Self::Not { sub_rule, .. } => sub_rule.collect_providers(out),
            _ => {}
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain { pattern, policy } => write!(f, "DOMAIN,{pattern},{policy}"),
            Self::DomainSuffix { suffix, policy } => write!(f, "DOMAIN-SUFFIX,{suffix},{policy}"),
            Self::DomainKeyword { keyword, policy } => {
                write!(f, "DOMAIN-KEYWORD,{keyword},{policy}")
            }
            Self::IpCidr {
                cidr,
                no_resolve,
                policy,
            } => {
                if *no_resolve {
                    write!(f, "IP-CIDR,{cidr},{policy},no-resolve")
                } else {
                    write!(f, "IP-CIDR,{cidr},{policy}")
                }
            }
            Self::SrcIpCidr { cidr, policy } => write!(f, "SRC-IP-CIDR,{cidr},{policy}"),
            Self::Network { network, policy } => {
                let net = match network {
                    Network::Tcp => "tcp",
                    Network::Udp => "udp",
                };
                write!(f, "NETWORK,{net},{policy}")
            }
            Self::DstPort { range, policy } => write!(f, "DST-PORT,{range},{policy}"),
            Self::SrcPort { range, policy } => write!(f, "SRC-PORT,{range},{policy}"),
            Self::RuleSet {
                provider,
                no_resolve,
                policy,
            } => {
                if *no_resolve {
                    write!(f, "RULE-SET,{provider},{policy},no-resolve")
                } else {
                    write!(f, "RULE-SET,{provider},{policy}")
                }
            }
            Self::And { sub_rules, policy } => {
                let inner: Vec<String> = sub_rules.iter().map(|s| format!("({s})")).collect();
                write!(f, "AND,({}),{policy}", inner.join(","))
            }
            Self::Or { sub_rules, policy } => {
                let inner: Vec<String> = sub_rules.iter().map(|s| format!("({s})")).collect();
                write!(f, "OR,({}),{policy}", inner.join(","))
            }
            Self::Not { sub_rule, policy } => write!(f, "NOT,(({sub_rule})),{policy}"),
            Self::Match { policy } => write!(f, "MATCH,{policy}"),
        }
    }
}

/// Result of evaluating a `RuleSet` against a target destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub policy: Policy,
    pub matched_rule: String,
    pub dns_resolved: bool,
}

/// Ordered list of rules ending with an explicit `MATCH` default rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    rules: Vec<Rule>,
    providers: Arc<RuleProviderRegistry>,
}

impl RuleSet {
    /// Creates a validated `RuleSet` with an empty provider registry.
    pub fn new(rules: Vec<Rule>) -> Result<Self, RuleError> {
        Self::with_providers(rules, Arc::new(RuleProviderRegistry::new()))
    }

    /// Creates a validated `RuleSet` bound to `providers` for `RULE-SET` evaluation.
    pub fn with_providers(
        rules: Vec<Rule>,
        providers: Arc<RuleProviderRegistry>,
    ) -> Result<Self, RuleError> {
        if rules.is_empty() {
            return Err(RuleError::EmptyRuleSet);
        }
        let last_idx = rules.len() - 1;
        for (idx, rule) in rules.iter().enumerate() {
            if matches!(rule, Rule::Match { .. }) && idx != last_idx {
                return Err(RuleError::MatchNotLast(idx));
            }
        }
        if !matches!(rules[last_idx], Rule::Match { .. }) {
            return Err(RuleError::MissingFinalMatch);
        }
        Ok(Self { rules, providers })
    }

    /// Returns a default `RuleSet` that sends all traffic to `DIRECT`.
    pub fn default_direct() -> Self {
        Self {
            rules: vec![Rule::Match {
                policy: Policy::Direct,
            }],
            providers: Arc::new(RuleProviderRegistry::new()),
        }
    }

    /// Returns the rule-provider registry associated with this rule set.
    pub fn providers(&self) -> &Arc<RuleProviderRegistry> {
        &self.providers
    }

    /// Returns the ordered rules slice.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Evaluates rules in declaration order and returns the first match using the default system resolver.
    pub async fn evaluate(&self, target: &TargetAddr) -> RuleMatch {
        let default_resolver = Resolver::default();
        self.evaluate_with_resolver(target, &default_resolver).await
    }

    /// Evaluates rules in declaration order and returns the first match using `resolver`.
    ///
    /// Defaults to `Network::Tcp` with no source address metadata. Prefer [`Self::evaluate_context`]
    /// when evaluating live inbound connections so `NETWORK`, `SRC-IP-CIDR`, and `SRC-PORT` match.
    pub async fn evaluate_with_resolver(
        &self,
        target: &TargetAddr,
        resolver: &Resolver,
    ) -> RuleMatch {
        let ctx = RuleEvalContext::new(target, Network::Tcp, None);
        self.evaluate_context(&ctx, resolver).await
    }

    /// Evaluates rules in declaration order against full connection metadata (`target`, `network`,
    /// `src_addr`) and returns the first match using `resolver`.
    ///
    /// DNS resolution is only invoked if an `IP-CIDR` rule without `no-resolve`
    /// is reached while evaluating a domain target. Resolved IPs are cached for the
    /// remainder of this evaluation call; failures to resolve simply skip IP matching
    /// and fall through to subsequent rules (ultimately `MATCH`).
    pub async fn evaluate_context(
        &self,
        ctx: &RuleEvalContext<'_>,
        resolver: &Resolver,
    ) -> RuleMatch {
        let target = ctx.target;
        let mut resolved_ips: Option<Vec<IpAddr>> = None;
        let mut dns_resolved = false;

        for rule in &self.rules {
            match rule {
                Rule::Domain { pattern, policy } => {
                    if let TargetHost::Domain(dom) = &target.host {
                        let norm = normalize_domain_for_match(dom);
                        if norm == *pattern {
                            return RuleMatch {
                                policy: policy.clone(),
                                matched_rule: rule.to_string(),
                                dns_resolved,
                            };
                        }
                    }
                }
                Rule::DomainSuffix { suffix, policy } => {
                    if let TargetHost::Domain(dom) = &target.host {
                        let norm = normalize_domain_for_match(dom);
                        if domain_matches_suffix(&norm, suffix) {
                            return RuleMatch {
                                policy: policy.clone(),
                                matched_rule: rule.to_string(),
                                dns_resolved,
                            };
                        }
                    }
                }
                Rule::DomainKeyword { keyword, policy } => {
                    if let TargetHost::Domain(dom) = &target.host {
                        let norm = normalize_domain_for_match(dom);
                        if norm.contains(keyword.as_str()) {
                            return RuleMatch {
                                policy: policy.clone(),
                                matched_rule: rule.to_string(),
                                dns_resolved,
                            };
                        }
                    }
                }
                Rule::IpCidr {
                    cidr,
                    no_resolve,
                    policy,
                } => match &target.host {
                    TargetHost::Ip(ip) => {
                        if cidr_matches_ip(cidr, *ip) {
                            return RuleMatch {
                                policy: policy.clone(),
                                matched_rule: rule.to_string(),
                                dns_resolved,
                            };
                        }
                    }
                    TargetHost::Domain(dom) => {
                        if *no_resolve {
                            continue;
                        }
                        let ips = match &resolved_ips {
                            Some(ips) => ips,
                            None => {
                                dns_resolved = true;
                                let looked_up = match resolver
                                    .resolve_ips(dom, ResolvePurpose::RuleEvaluation)
                                    .await
                                {
                                    Ok(ips) => ips,
                                    Err(err) => {
                                        debug!(
                                            target = %target,
                                            error = %err,
                                            "DNS lookup during IP-CIDR rule evaluation failed; skipping IP-CIDR match"
                                        );
                                        Vec::new()
                                    }
                                };
                                resolved_ips = Some(looked_up);
                                resolved_ips.as_ref().expect("just initialized")
                            }
                        };
                        if ips.iter().any(|ip| cidr_matches_ip(cidr, *ip)) {
                            return RuleMatch {
                                policy: policy.clone(),
                                matched_rule: rule.to_string(),
                                dns_resolved,
                            };
                        }
                    }
                },
                Rule::SrcIpCidr { cidr, policy } => {
                    if let Some(src) = ctx.src_addr {
                        if cidr_matches_ip(cidr, src.ip()) {
                            return RuleMatch {
                                policy: policy.clone(),
                                matched_rule: rule.to_string(),
                                dns_resolved,
                            };
                        }
                    }
                }
                Rule::Network { network, policy } => {
                    if ctx.network == *network {
                        return RuleMatch {
                            policy: policy.clone(),
                            matched_rule: rule.to_string(),
                            dns_resolved,
                        };
                    }
                }
                Rule::DstPort { range, policy } => {
                    if range.contains(target.port) {
                        return RuleMatch {
                            policy: policy.clone(),
                            matched_rule: rule.to_string(),
                            dns_resolved,
                        };
                    }
                }
                Rule::SrcPort { range, policy } => {
                    if let Some(src) = ctx.src_addr {
                        if range.contains(src.port()) {
                            return RuleMatch {
                                policy: policy.clone(),
                                matched_rule: rule.to_string(),
                                dns_resolved,
                            };
                        }
                    }
                }
                Rule::RuleSet {
                    provider,
                    no_resolve,
                    policy,
                } => {
                    if let Some(entry) = self.providers.get(provider) {
                        let compiled = entry.snapshot();
                        if matches!(target.host, TargetHost::Domain(_))
                            && !*no_resolve
                            && compiled.has_ip_rules()
                            && resolved_ips.is_none()
                        {
                            if let TargetHost::Domain(dom) = &target.host {
                                dns_resolved = true;
                                let looked_up = resolver
                                    .resolve_ips(dom, ResolvePurpose::RuleEvaluation)
                                    .await
                                    .unwrap_or_default();
                                resolved_ips = Some(looked_up);
                            }
                        }
                        if compiled.matches(ctx, resolved_ips.as_deref(), *no_resolve) {
                            return RuleMatch {
                                policy: policy.clone(),
                                matched_rule: rule.to_string(),
                                dns_resolved,
                            };
                        }
                    }
                }
                Rule::And { sub_rules, policy } => {
                    if matches!(target.host, TargetHost::Domain(_))
                        && resolved_ips.is_none()
                        && sub_rules.iter().any(|s| s.may_need_dns_resolution())
                    {
                        if let TargetHost::Domain(dom) = &target.host {
                            dns_resolved = true;
                            resolved_ips = Some(
                                resolver
                                    .resolve_ips(dom, ResolvePurpose::RuleEvaluation)
                                    .await
                                    .unwrap_or_default(),
                            );
                        }
                    }
                    if sub_rules.iter().all(|s| {
                        s.matches_with_providers(
                            ctx,
                            resolved_ips.as_deref(),
                            false,
                            Some(&self.providers),
                        )
                    }) {
                        return RuleMatch {
                            policy: policy.clone(),
                            matched_rule: rule.to_string(),
                            dns_resolved,
                        };
                    }
                }
                Rule::Or { sub_rules, policy } => {
                    if matches!(target.host, TargetHost::Domain(_))
                        && resolved_ips.is_none()
                        && sub_rules.iter().any(|s| s.may_need_dns_resolution())
                    {
                        if let TargetHost::Domain(dom) = &target.host {
                            dns_resolved = true;
                            resolved_ips = Some(
                                resolver
                                    .resolve_ips(dom, ResolvePurpose::RuleEvaluation)
                                    .await
                                    .unwrap_or_default(),
                            );
                        }
                    }
                    if sub_rules.iter().any(|s| {
                        s.matches_with_providers(
                            ctx,
                            resolved_ips.as_deref(),
                            false,
                            Some(&self.providers),
                        )
                    }) {
                        return RuleMatch {
                            policy: policy.clone(),
                            matched_rule: rule.to_string(),
                            dns_resolved,
                        };
                    }
                }
                Rule::Not { sub_rule, policy } => {
                    if matches!(target.host, TargetHost::Domain(_))
                        && resolved_ips.is_none()
                        && sub_rule.may_need_dns_resolution()
                    {
                        if let TargetHost::Domain(dom) = &target.host {
                            dns_resolved = true;
                            resolved_ips = Some(
                                resolver
                                    .resolve_ips(dom, ResolvePurpose::RuleEvaluation)
                                    .await
                                    .unwrap_or_default(),
                            );
                        }
                    }
                    if !sub_rule.matches_with_providers(
                        ctx,
                        resolved_ips.as_deref(),
                        false,
                        Some(&self.providers),
                    ) {
                        return RuleMatch {
                            policy: policy.clone(),
                            matched_rule: rule.to_string(),
                            dns_resolved,
                        };
                    }
                }
                Rule::Match { policy } => {
                    return RuleMatch {
                        policy: policy.clone(),
                        matched_rule: rule.to_string(),
                        dns_resolved,
                    };
                }
            }
        }

        unreachable!("RuleSet invariant guarantees a trailing MATCH rule")
    }
}

fn normalize_domain(raw: &str) -> Result<String, RuleError> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(RuleError::InvalidDomain(raw.to_string()));
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Err(RuleError::InvalidDomain(format!(
            "{raw}: expected domain name, got IP literal"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn normalize_domain_for_match(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn cidr_matches_ip(cidr: &IpCidr, ip: IpAddr) -> bool {
    if cidr.contains(ip) {
        return true;
    }
    // Match IPv4-mapped IPv6 addresses (::ffff:127.0.0.1) against IPv4 CIDRs cleanly.
    if let (IpCidr::V4 { .. }, IpAddr::V6(v6)) = (cidr, ip) {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return cidr.contains(IpAddr::V4(v4));
        }
    }
    false
}

fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    if domain == suffix {
        return true;
    }
    if domain.len() > suffix.len() {
        let prefix_len = domain.len() - suffix.len();
        return domain.ends_with(suffix) && domain.as_bytes()[prefix_len - 1] == b'.';
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_async<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn test_ip_cidr_v4_and_v6_matching() {
        let v4 = IpCidr::parse("192.0.2.15/24").unwrap();
        assert_eq!(v4.to_string(), "192.0.2.0/24");
        assert!(v4.contains("192.0.2.1".parse().unwrap()));
        assert!(v4.contains("192.0.2.254".parse().unwrap()));
        assert!(!v4.contains("192.0.3.1".parse().unwrap()));
        assert!(!v4.contains("2001:db8::1".parse().unwrap()));

        let v6 = IpCidr::parse("2001:db8:abcd::1/48").unwrap();
        assert_eq!(v6.to_string(), "2001:db8:abcd::/48");
        assert!(v6.contains("2001:db8:abcd:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2001:db8:abce::1".parse().unwrap()));
        assert!(!v6.contains("192.0.2.1".parse().unwrap()));

        assert!(IpCidr::parse("192.0.2.0/33").is_err());
        assert!(IpCidr::parse("2001:db8::/129").is_err());
        assert!(IpCidr::parse("192.0.2.0").is_err());
    }

    #[test]
    fn test_ruleset_validation_enforces_single_trailing_match() {
        assert_eq!(RuleSet::new(vec![]), Err(RuleError::EmptyRuleSet));
        assert_eq!(
            RuleSet::new(vec![Rule::parse("DOMAIN,example.com,REJECT").unwrap()]),
            Err(RuleError::MissingFinalMatch)
        );
        assert_eq!(
            RuleSet::new(vec![
                Rule::parse("MATCH,DIRECT").unwrap(),
                Rule::parse("DOMAIN,example.com,REJECT").unwrap(),
            ]),
            Err(RuleError::MatchNotLast(0))
        );
    }

    #[test]
    fn test_domain_and_suffix_boundary_evaluation() {
        let rules = RuleSet::new(vec![
            Rule::parse("DOMAIN,Exact.Example.COM.,REJECT").unwrap(),
            Rule::parse("DOMAIN-SUFFIX,example.org,REJECT").unwrap(),
            Rule::parse("MATCH,DIRECT").unwrap(),
        ])
        .unwrap();

        run_async(async move {
            let m1 = rules
                .evaluate(&TargetAddr::new(
                    TargetHost::Domain("exact.example.com".into()),
                    443,
                ))
                .await;
            assert_eq!(m1.policy, Policy::Reject);
            assert!(!m1.dns_resolved);

            let m2 = rules
                .evaluate(&TargetAddr::new(
                    TargetHost::Domain("sub.example.org".into()),
                    443,
                ))
                .await;
            assert_eq!(m2.policy, Policy::Reject);

            let m3 = rules
                .evaluate(&TargetAddr::new(
                    TargetHost::Domain("badexample.org".into()),
                    443,
                ))
                .await;
            assert_eq!(m3.policy, Policy::Direct);
        });
    }

    #[test]
    fn test_ip_cidr_no_resolve_skips_dns_for_domain() {
        let rules = RuleSet::new(vec![
            Rule::parse("IP-CIDR,127.0.0.0/8,REJECT,no-resolve").unwrap(),
            Rule::parse("MATCH,DIRECT").unwrap(),
        ])
        .unwrap();

        run_async(async move {
            let m = rules
                .evaluate(&TargetAddr::new(TargetHost::Domain("localhost".into()), 80))
                .await;
            assert_eq!(m.policy, Policy::Direct);
            assert!(!m.dns_resolved);
        });
    }

    #[test]
    fn test_ip_cidr_resolves_localhost_when_no_resolve_is_false() {
        let rules = RuleSet::new(vec![
            Rule::parse("IP-CIDR,127.0.0.0/8,REJECT").unwrap(),
            Rule::parse("IP-CIDR,::1/128,REJECT").unwrap(),
            Rule::parse("MATCH,DIRECT").unwrap(),
        ])
        .unwrap();

        run_async(async move {
            let m = rules
                .evaluate(&TargetAddr::new(TargetHost::Domain("localhost".into()), 80))
                .await;
            assert_eq!(m.policy, Policy::Reject);
            assert!(m.dns_resolved);
        });
    }

    #[test]
    fn test_v02_extended_rules_keyword_network_ports_src_cidr_and_reject_drop() {
        let rules = RuleSet::new(vec![
            Rule::parse("DOMAIN-KEYWORD,tracker,REJECT-DROP").unwrap(),
            Rule::parse("NETWORK,udp,REJECT-DROP").unwrap(),
            Rule::parse("DST-PORT,8000-8080,PROXY").unwrap(),
            Rule::parse("SRC-PORT,50000-50010,REJECT").unwrap(),
            Rule::parse("SRC-IP-CIDR,192.0.2.0/24,DIRECT").unwrap(),
            Rule::parse("MATCH,REJECT").unwrap(),
        ])
        .unwrap();

        let resolver = Resolver::default();
        run_async(async move {
            let t_kw = TargetAddr::new(TargetHost::Domain("ads.MyTracker.example".into()), 443);
            let m1 = rules
                .evaluate_context(&RuleEvalContext::new(&t_kw, Network::Tcp, None), &resolver)
                .await;
            assert_eq!(m1.policy, Policy::RejectDrop);
            assert_eq!(m1.matched_rule, "DOMAIN-KEYWORD,tracker,REJECT-DROP");

            let t_udp: TargetAddr = "198.51.100.1:53".parse().unwrap();
            let m2 = rules
                .evaluate_context(&RuleEvalContext::new(&t_udp, Network::Udp, None), &resolver)
                .await;
            assert_eq!(m2.policy, Policy::RejectDrop);

            let t_port: TargetAddr = "198.51.100.1:8050".parse().unwrap();
            let m3 = rules
                .evaluate_context(
                    &RuleEvalContext::new(&t_port, Network::Tcp, None),
                    &resolver,
                )
                .await;
            assert_eq!(m3.policy, Policy::Outbound("PROXY".into()));

            let t_other: TargetAddr = "198.51.100.1:443".parse().unwrap();
            let m4 = rules
                .evaluate_context(
                    &RuleEvalContext::new(
                        &t_other,
                        Network::Tcp,
                        Some("192.0.2.10:50005".parse().unwrap()),
                    ),
                    &resolver,
                )
                .await;
            assert_eq!(m4.policy, Policy::Reject);

            let m5 = rules
                .evaluate_context(
                    &RuleEvalContext::new(
                        &t_other,
                        Network::Tcp,
                        Some("192.0.2.10:40000".parse().unwrap()),
                    ),
                    &resolver,
                )
                .await;
            assert_eq!(m5.policy, Policy::Direct);
        });

        assert!(Rule::parse("DST-PORT,0,DIRECT").is_err());
        assert!(Rule::parse("DST-PORT,8080-8000,DIRECT").is_err());
        assert!(Rule::parse("NETWORK,icmp,DIRECT").is_err());
        assert!(Rule::parse("DOMAIN-KEYWORD,   ,DIRECT").is_err());
    }
}
