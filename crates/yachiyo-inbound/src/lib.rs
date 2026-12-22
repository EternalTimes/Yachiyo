// SPDX-License-Identifier: AGPL-3.0-only

//! # yachiyo-inbound
//!
//! Inbound connection handling, protocol sniffing, SOCKS5 and HTTP CONNECT proxies.

pub mod http;
pub mod listener;
pub mod sniffer;
pub mod socks5;
pub mod udp_relay;

pub use http::{
    HttpConnectRequest, HttpInboundRequest, HttpParseError, HttpPlainRequest, HttpVersion,
    MAX_HEADER_SIZE, handle_http_connection, handshake_and_parse_inbound,
    parse_http_connect_request, parse_http_inbound_request, read_http_connect_request,
    read_http_inbound_request,
};
pub use listener::{InboundConfig, InboundListener, ListenerKind, RuntimeSnapshot, run_server};
pub use sniffer::{InboundProtocol, Protocol, SniffError, identify_protocol, sniff_protocol};
pub use socks5::{
    RepCode, Socks5Command, Socks5Error, Socks5Request, encode_reply, handle_handshake,
    handle_handshake_request, handshake_and_parse_request, negotiate_auth, parse_connect_request,
    parse_request, send_udp_associate_reply, write_reply, write_reply_for_io_error,
};
