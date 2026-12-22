// SPDX-License-Identifier: AGPL-3.0-only

//! VLESS v0 outbound support over TLS 1.3 (with pure-Rust `X25519MLKEM768` PQ hybrid)
//! and optional RFC 6455 WebSocket transport (`transport: { type: ws }`).
//!
//! Supports both TCP (`CMD = 0x01`) and UDP (`CMD = 0x02`, length-prefixed per-target stream).

use std::fmt;
use std::io::{Error, ErrorKind};
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::address::{TargetAddr, TargetHost};
use crate::forward::OutboundStream;
use crate::outbound::DirectDialer;
use crate::reality::{RealityConfig, RealityStream};
use crate::resolver::{ResolvePurpose, Resolver};
use crate::transport_ws::{WsStream, WsTransportConfig};

/// VLESS protocol version 0.
pub const VLESS_VERSION: u8 = 0x00;
/// VLESS command: TCP stream (`0x01`).
pub const VLESS_CMD_TCP: u8 = 0x01;
/// VLESS command: UDP over stream (`0x02`).
pub const VLESS_CMD_UDP: u8 = 0x02;

/// VLESS wire address type: IPv4 (`0x01`).
pub const VLESS_ATYP_IPV4: u8 = 0x01;
/// VLESS wire address type: Domain (`0x02`, note: distinct from SOCKS5 `0x03`).
pub const VLESS_ATYP_DOMAIN: u8 = 0x02;
/// VLESS wire address type: IPv6 (`0x03`, note: distinct from SOCKS5 `0x04`).
pub const VLESS_ATYP_IPV6: u8 = 0x03;

/// Parsed 16-byte VLESS user identifier (redacted in `Debug` output).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VlessUuid([u8; 16]);

impl VlessUuid {
    /// Returns the raw 16-byte UUID bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for VlessUuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_UUID]")
    }
}

impl FromStr for VlessUuid {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let hex_only: String = if trimmed.len() == 36 {
            let bytes = trimmed.as_bytes();
            if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
                return Err("invalid UUID hyphen positions".to_string());
            }
            trimmed.chars().filter(|&c| c != '-').collect()
        } else if trimmed.len() == 32 {
            trimmed.to_string()
        } else {
            return Err("UUID must be 36-char hyphenated or 32-char hex string".to_string());
        };

        if hex_only.len() != 32 {
            return Err("UUID must contain exactly 32 hexadecimal digits".to_string());
        }

        let mut out = [0u8; 16];
        let hex_bytes = hex_only.as_bytes();
        for i in 0..16 {
            let hi = hex_nibble(hex_bytes[i * 2])
                .ok_or_else(|| "invalid hex character in UUID".to_string())?;
            let lo = hex_nibble(hex_bytes[i * 2 + 1])
                .ok_or_else(|| "invalid hex character in UUID".to_string())?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes a VLESS v0 request header:
/// `[version=0x00][uuid 16B][addons_len=0x00][cmd][port u16 BE][atyp][addr][initial_payload]`.
pub fn encode_vless_request_header(
    uuid: &VlessUuid,
    cmd: u8,
    target: &TargetAddr,
    initial_payload: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let payload_len = initial_payload.map_or(0, |p| p.len());
    let mut buf = Vec::with_capacity(64 + payload_len);
    buf.push(VLESS_VERSION);
    buf.extend_from_slice(uuid.as_bytes());
    buf.push(0x00); // addons length = 0
    buf.push(cmd);
    buf.extend_from_slice(&target.port.to_be_bytes());

    match &target.host {
        TargetHost::Ip(IpAddr::V4(v4)) => {
            buf.push(VLESS_ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        TargetHost::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("invalid VLESS domain length: {}", bytes.len()),
                ));
            }
            buf.push(VLESS_ATYP_DOMAIN);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
        }
        TargetHost::Ip(IpAddr::V6(v6)) => {
            buf.push(VLESS_ATYP_IPV6);
            buf.extend_from_slice(&v6.octets());
        }
    }

    if let Some(payload) = initial_payload {
        buf.extend_from_slice(payload);
    }
    Ok(buf)
}

/// Validated VLESS outbound configuration (`type: vless`).
#[derive(Clone)]
pub struct VlessOutboundConfig {
    /// Upstream VLESS server target address (`host:port`).
    pub server: TargetAddr,
    /// User UUID (redacted in `Debug` output).
    pub uuid: VlessUuid,
    /// Optional TLS SNI override.
    pub sni: Option<String>,
    /// Configured ALPN protocols.
    pub alpn: Vec<String>,
    /// Optional path to custom CA certificate bundle (PEM or DER).
    pub ca_cert: Option<PathBuf>,
    /// Whether to skip TLS certificate verification.
    pub skip_cert_verify: bool,
    /// Whether to permit modern ECDHE+AEAD TLS 1.2 in addition to TLS 1.3 (default: false).
    pub allow_tls12: bool,
    /// Optional RFC 6455 WebSocket transport layered over TLS.
    pub ws: Option<WsTransportConfig>,
    /// Optional XTLS REALITY authentication config (mutually exclusive with standard TLS CA options).
    pub reality: Option<RealityConfig>,
    /// Cached TLS client configuration (TLS 1.3-only default + `X25519MLKEM768` PQ hybrid).
    pub tls_config: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for VlessOutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessOutboundConfig")
            .field("server", &self.server)
            .field("uuid", &self.uuid)
            .field("sni", &self.sni)
            .field("alpn", &self.alpn)
            .field("ca_cert", &self.ca_cert)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("allow_tls12", &self.allow_tls12)
            .field("ws", &self.ws)
            .field("reality", &self.reality)
            .finish()
    }
}

impl PartialEq for VlessOutboundConfig {
    fn eq(&self, other: &Self) -> bool {
        self.server == other.server
            && self.uuid == other.uuid
            && self.sni == other.sni
            && self.alpn == other.alpn
            && self.ca_cert == other.ca_cert
            && self.skip_cert_verify == other.skip_cert_verify
            && self.allow_tls12 == other.allow_tls12
            && self.ws == other.ws
            && self.reality == other.reality
    }
}
impl Eq for VlessOutboundConfig {}

enum RespHeaderState {
    ReadingPrefix { buf: [u8; 2], pos: usize },
    ReadingAddons { remaining: usize },
    Done,
}

/// Async stream wrapper that lazily strips the VLESS v0 server response header
/// (`[version=0x00][addons_len u8][addons]`) on the first read before yielding payload bytes.
pub struct VlessStream<S> {
    inner: S,
    resp_state: RespHeaderState,
}

impl<S> VlessStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            resp_state: RespHeaderState::ReadingPrefix {
                buf: [0u8; 2],
                pos: 0,
            },
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), Error>> {
        let this = self.get_mut();

        loop {
            match &mut this.resp_state {
                RespHeaderState::Done => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                RespHeaderState::ReadingPrefix { buf: pbuf, pos } => {
                    while *pos < 2 {
                        let mut rb = ReadBuf::new(&mut pbuf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        this.resp_state = RespHeaderState::Done;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(Error::new(
                                        ErrorKind::UnexpectedEof,
                                        "unexpected EOF reading VLESS response header",
                                    )));
                                }
                                *pos += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    if pbuf[0] != VLESS_VERSION {
                        return Poll::Ready(Err(Error::new(
                            ErrorKind::InvalidData,
                            format!("unsupported VLESS response version 0x{:02x}", pbuf[0]),
                        )));
                    }
                    let addons_len = pbuf[1] as usize;
                    this.resp_state = if addons_len == 0 {
                        RespHeaderState::Done
                    } else {
                        RespHeaderState::ReadingAddons {
                            remaining: addons_len,
                        }
                    };
                }
                RespHeaderState::ReadingAddons { remaining } => {
                    let mut discard = [0u8; 256];
                    while *remaining > 0 {
                        let to_read = (*remaining).min(discard.len());
                        let mut rb = ReadBuf::new(&mut discard[..to_read]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(Error::new(
                                        ErrorKind::UnexpectedEof,
                                        "unexpected EOF reading VLESS response addons",
                                    )));
                                }
                                *remaining -= n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    this.resp_state = RespHeaderState::Done;
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Error>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Encodes a single VLESS UDP datagram frame (`[u16 BE length][payload]`).
pub fn encode_vless_udp_packet(payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() > u16::MAX as usize {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!(
                "VLESS UDP payload length {} exceeds 65535 bytes",
                payload.len()
            ),
        ));
    }
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reads a single VLESS UDP datagram frame (`[u16 BE length][payload]`) from `reader`.
/// Returns `Ok(None)` on clean EOF.
pub async fn read_vless_udp_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, Error> {
    let mut len_buf = [0u8; 2];
    match reader.read_exact(&mut len_buf[..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    reader.read_exact(&mut len_buf[1..2]).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some(payload))
}

/// Asynchronous outbound dialer for VLESS v0 over TLS 1.3 (and optional WebSocket).
pub struct VlessDialer;

impl VlessDialer {
    async fn connect_transport_with_header(
        cfg: &VlessOutboundConfig,
        cmd: u8,
        target: &TargetAddr,
        connect_timeout: Duration,
        initial_data: Option<&[u8]>,
        resolver: Arc<Resolver>,
    ) -> Result<OutboundStream, Error> {
        let deadline = Instant::now() + connect_timeout;

        let (server_name, default_ws_host) = match &cfg.sni {
            Some(sni) => {
                let sn = ServerName::try_from(sni.clone()).map_err(|e| {
                    Error::new(ErrorKind::InvalidInput, format!("invalid SNI '{sni}': {e}"))
                })?;
                (sn, sni.clone())
            }
            None => match &cfg.server.host {
                TargetHost::Domain(domain) => {
                    let sn = ServerName::try_from(domain.clone()).map_err(|e| {
                        Error::new(
                            ErrorKind::InvalidInput,
                            format!("invalid server domain '{domain}': {e}"),
                        )
                    })?;
                    (sn, domain.clone())
                }
                TargetHost::Ip(ip) => (ServerName::IpAddress((*ip).into()), ip.to_string()),
            },
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                ErrorKind::TimedOut,
                format!("connect timeout exceeded before dialing {}", cfg.server),
            ));
        }
        let tcp_stream = DirectDialer::new(remaining)
            .with_resolver(resolver, ResolvePurpose::Bootstrap)
            .dial(&cfg.server)
            .await?;

        let header = encode_vless_request_header(&cfg.uuid, cmd, target, initial_data)?;

        if let Some(ref reality_cfg) = cfg.reality {
            let sni_str = cfg.sni.as_deref().unwrap_or(&default_ws_host);
            let reality_stream =
                RealityStream::connect(tcp_stream, sni_str, reality_cfg, &cfg.alpn, deadline)
                    .await?;
            if let Some(ref ws_cfg) = cfg.ws {
                let mut ws_stream =
                    WsStream::connect(reality_stream, ws_cfg, &default_ws_host, deadline).await?;
                tokio::time::timeout_at(deadline, ws_stream.write_all(&header))
                    .await
                    .map_err(|_| {
                        Error::new(ErrorKind::TimedOut, "sending VLESS header timed out")
                    })??;
                tokio::time::timeout_at(deadline, ws_stream.flush())
                    .await
                    .map_err(|_| {
                        Error::new(ErrorKind::TimedOut, "flushing VLESS header timed out")
                    })??;
                return Ok(OutboundStream::boxed(VlessStream::new(ws_stream)));
            } else {
                let mut reality_stream = reality_stream;
                tokio::time::timeout_at(deadline, reality_stream.write_all(&header))
                    .await
                    .map_err(|_| {
                        Error::new(ErrorKind::TimedOut, "sending VLESS header timed out")
                    })??;
                tokio::time::timeout_at(deadline, reality_stream.flush())
                    .await
                    .map_err(|_| {
                        Error::new(ErrorKind::TimedOut, "flushing VLESS header timed out")
                    })??;
                return Ok(OutboundStream::boxed(VlessStream::new(reality_stream)));
            }
        }

        let connector = TlsConnector::from(Arc::clone(&cfg.tls_config));
        let tls_stream =
            tokio::time::timeout_at(deadline, connector.connect(server_name, tcp_stream))
                .await
                .map_err(|_| {
                    Error::new(
                        ErrorKind::TimedOut,
                        format!(
                            "VLESS TLS handshake to {} timed out after {:?}",
                            cfg.server, connect_timeout
                        ),
                    )
                })?
                .map_err(|e| {
                    Error::new(
                        ErrorKind::InvalidData,
                        format!("VLESS TLS handshake to {} failed: {e}", cfg.server),
                    )
                })?;

        if let Some(ref ws_cfg) = cfg.ws {
            let mut ws_stream =
                WsStream::connect(tls_stream, ws_cfg, &default_ws_host, deadline).await?;
            tokio::time::timeout_at(deadline, ws_stream.write_all(&header))
                .await
                .map_err(|_| Error::new(ErrorKind::TimedOut, "sending VLESS header timed out"))??;
            tokio::time::timeout_at(deadline, ws_stream.flush())
                .await
                .map_err(|_| {
                    Error::new(ErrorKind::TimedOut, "flushing VLESS header timed out")
                })??;
            Ok(OutboundStream::boxed(VlessStream::new(ws_stream)))
        } else {
            let mut tls_stream = tls_stream;
            tokio::time::timeout_at(deadline, tls_stream.write_all(&header))
                .await
                .map_err(|_| Error::new(ErrorKind::TimedOut, "sending VLESS header timed out"))??;
            tokio::time::timeout_at(deadline, tls_stream.flush())
                .await
                .map_err(|_| {
                    Error::new(ErrorKind::TimedOut, "flushing VLESS header timed out")
                })??;
            Ok(OutboundStream::boxed(VlessStream::new(tls_stream)))
        }
    }

    /// Connects a VLESS TCP (`cmd = 0x01`) tunnel using the system resolver.
    pub async fn dial(
        cfg: &VlessOutboundConfig,
        target: &TargetAddr,
        connect_timeout: Duration,
        initial_data: Option<&[u8]>,
    ) -> Result<OutboundStream, Error> {
        Self::dial_with_resolver(
            cfg,
            target,
            connect_timeout,
            initial_data,
            Resolver::system_default(),
        )
        .await
    }

    /// Connects a VLESS TCP (`cmd = 0x01`) tunnel using `resolver`.
    pub async fn dial_with_resolver(
        cfg: &VlessOutboundConfig,
        target: &TargetAddr,
        connect_timeout: Duration,
        initial_data: Option<&[u8]>,
        resolver: Arc<Resolver>,
    ) -> Result<OutboundStream, Error> {
        Self::connect_transport_with_header(
            cfg,
            VLESS_CMD_TCP,
            target,
            connect_timeout,
            initial_data,
            resolver,
        )
        .await
    }

    /// Connects a VLESS UDP (`cmd = 0x02`) stream bound to `target` using `resolver`.
    pub async fn dial_udp_with_resolver(
        cfg: &VlessOutboundConfig,
        target: &TargetAddr,
        connect_timeout: Duration,
        resolver: Arc<Resolver>,
    ) -> Result<OutboundStream, Error> {
        Self::connect_transport_with_header(
            cfg,
            VLESS_CMD_UDP,
            target,
            connect_timeout,
            None,
            resolver,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vless_uuid_parsing_and_redaction() {
        let uuid: VlessUuid = "11111111-2222-3333-4444-555555555555".parse().unwrap();
        assert_eq!(
            uuid.as_bytes(),
            &[
                0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55,
                0x55, 0x55
            ]
        );
        let dbg = format!("{uuid:?}");
        assert!(dbg.contains("[REDACTED_UUID]"));
        assert!(!dbg.contains("11111111"));

        assert!("not-a-uuid".parse::<VlessUuid>().is_err());
        assert!(
            "11111111-2222-3333-4444-55555555555g"
                .parse::<VlessUuid>()
                .is_err()
        );
    }

    #[test]
    fn test_vless_header_encoding_atyp_order() {
        let uuid: VlessUuid = "00010203-0405-0607-0809-0a0b0c0d0e0f".parse().unwrap();

        // Domain target: port BEFORE atyp=0x02 + 1-byte len + domain
        let target: TargetAddr = "example.com:443".parse().unwrap();
        let hdr = encode_vless_request_header(&uuid, VLESS_CMD_TCP, &target, Some(b"hi")).unwrap();
        assert_eq!(hdr[0], 0x00); // version
        assert_eq!(&hdr[1..17], uuid.as_bytes());
        assert_eq!(hdr[17], 0x00); // addons len
        assert_eq!(hdr[18], VLESS_CMD_TCP);
        assert_eq!(&hdr[19..21], &443u16.to_be_bytes());
        assert_eq!(hdr[21], VLESS_ATYP_DOMAIN); // 0x02
        assert_eq!(hdr[22], 11);
        assert_eq!(&hdr[23..34], b"example.com");
        assert_eq!(&hdr[34..], b"hi");

        // IPv6 target: atyp=0x03
        let target6: TargetAddr = "[2001:db8::1]:8443".parse().unwrap();
        let hdr6 = encode_vless_request_header(&uuid, VLESS_CMD_UDP, &target6, None).unwrap();
        assert_eq!(hdr6[18], VLESS_CMD_UDP);
        assert_eq!(&hdr6[19..21], &8443u16.to_be_bytes());
        assert_eq!(hdr6[21], VLESS_ATYP_IPV6); // 0x03
        assert_eq!(hdr6.len(), 22 + 16);
    }
}
