// SPDX-License-Identifier: AGPL-3.0-only

//! # yachiyo-core
//!
//! Core types, dialers, connection tracking, and forwarding kernel for Project Yachiyo.

pub mod address;
pub mod config;
pub mod connection;
pub mod context;
pub mod diagnostics;
pub mod forward;
pub mod group;
pub mod http_outbound;
pub mod mihomo;
pub mod outbound;
pub mod pq;
pub mod reality;
pub mod resolver;
pub mod rule;
pub mod ruleset;
pub mod shadowsocks;
pub mod socks5_outbound;
pub mod tls;
pub mod transport_ws;
pub mod trojan;
pub mod udp;
pub mod vless;

pub use address::{AddressParseError, TargetAddr, TargetHost};
pub use config::{CURRENT_SCHEMA_VERSION, Config, ConfigError, is_loopback_socket_addr};
pub use connection::{ConnectionGuard, ConnectionTracker, DEFAULT_MAX_CONNECTIONS};
pub use context::{ConnMetadata, InboundKind, Network};
pub use diagnostics::{
    ActiveConnGuard, ActiveConnSnapshot, DiagnosticsTracker, RuntimeStatusSnapshot,
    TrafficStatsSnapshot, escape_json, redact_credentials,
};
pub use forward::{
    DEFAULT_BUFFER_SIZE, DEFAULT_IDLE_TIMEOUT, OutboundStream, TransferStats,
    copy_bidirectional_with_idle_timeout,
};
pub use group::{
    DEFAULT_HEALTH_CHECK_INTERVAL, DEFAULT_HEALTH_CHECK_TIMEOUT, DEFAULT_HEALTH_CHECK_URL,
    DEFAULT_URL_TEST_TOLERANCE, FallbackGroup, NodeHealth, NodeHealthReport, OutboundRegistry,
    OutboundResolveError, OutboundTarget, ProbeError, ResolvedOutbound, SelectorGroup,
    UrlTestGroup, parse_http_probe_url, probe_candidate, probe_candidate_with_resolver, probe_leaf,
    probe_leaf_with_resolver,
};
pub use http_outbound::{HttpAuth, HttpDialer, HttpOutboundConfig, encode_base64};
pub use mihomo::{TranslationOutput, TranslationReport, UnsupportedItem, translate_mihomo_yaml};
pub use outbound::{DirectDialer, dial_direct, dial_direct_with_resolver};
pub use pq::X25519MLKEM768;
pub use reality::{RealityConfig, RealityStream, x25519};
pub use resolver::{
    DEFAULT_DNS_CACHE_SIZE, DEFAULT_DNS_MAX_TTL, DEFAULT_DNS_NEGATIVE_TTL, DEFAULT_DNS_TIMEOUT,
    DnsConfig, DnsConfigError, DnsStatsSnapshot, DnsUpstream, MAX_DNS_MESSAGE_BYTES, RecordType,
    ResolvePurpose, Resolver, build_dns_query,
};
pub use rule::{
    IpCidr, Policy, PortRange, Rule, RuleError, RuleEvalContext, RuleMatch, RuleMatcher, RuleSet,
};
pub use ruleset::{
    CompiledRuleSet, DEFAULT_RULE_PROVIDER_INTERVAL, DEFAULT_RULE_PROVIDER_TIMEOUT, DomainTrie,
    IpCidrSet, MAX_RULE_PROVIDER_BYTES, MAX_RULE_PROVIDER_ENTRIES, RuleProviderBehavior,
    RuleProviderEntry, RuleProviderFormat, RuleProviderRegistry, RuleProviderSource,
    load_local_rule_provider_file, parse_https_provider_url, parse_rule_provider_payload,
};
pub use shadowsocks::{
    ShadowsocksCipher, ShadowsocksDialer, ShadowsocksOutboundConfig, ShadowsocksStream,
    ShadowsocksUdpSession, decode_shadowsocks_udp_packet, encode_shadowsocks_udp_packet,
};
pub use socks5_outbound::{Socks5Auth, Socks5Dialer, Socks5OutboundConfig, Socks5UdpAssociation};
pub use tls::{build_tls_client_config_with_options, modern_crypto_provider};
pub use transport_ws::{WsStream, WsTransportConfig, compute_websocket_accept};
pub use trojan::{
    SkipServerVerification, TROJAN_CMD_CONNECT, TROJAN_CMD_UDP_ASSOCIATE, TrojanDialer,
    TrojanOutboundConfig, build_tls_client_config, build_tls_client_config_with_ca,
    encode_trojan_header, encode_trojan_header_with_cmd, load_ca_certs_from_bytes,
    load_ca_certs_from_file, sha224_digest, sha224_hex, sha224_hex_bytes,
};
pub use udp::{
    DEFAULT_MAX_UDP_SESSIONS, DEFAULT_UDP_IDLE_TIMEOUT, MAX_UDP_PACKET_SIZE, MAX_UDP_PAYLOAD_SIZE,
    Socks5UdpPacket, UdpCodecError, decode_socks5_udp_packet, decode_wire_target,
    encode_socks5_udp_packet, encode_trojan_udp_packet, encode_wire_target, read_trojan_udp_packet,
    read_wire_target, resolve_udp_target, resolve_udp_target_with_resolver,
};
pub use vless::{
    VLESS_CMD_TCP, VLESS_CMD_UDP, VLESS_VERSION, VlessDialer, VlessOutboundConfig, VlessStream,
    VlessUuid, encode_vless_request_header, encode_vless_udp_packet, read_vless_udp_packet,
};
