// SPDX-License-Identifier: AGPL-3.0-only

//! UDP datagram framing codecs (SOCKS5 RFC 1928 §7 and Trojan UDP) and target resolution helpers.

use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::Instant;

use crate::address::{AddressParseError, TargetAddr, TargetHost};
use crate::resolver::{ResolvePurpose, Resolver};

/// Default idle timeout for a UDP relay association (60 seconds).
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default maximum concurrent upstream UDP relay sessions per daemon/association.
pub const DEFAULT_MAX_UDP_SESSIONS: usize = 1024;

/// Maximum UDP packet buffer size (64 KiB - 1).
pub const MAX_UDP_PACKET_SIZE: usize = 65_535;

/// Maximum IPv4 UDP datagram payload size.
pub const MAX_UDP_PAYLOAD_SIZE: usize = 65_507;

/// SOCKS5 / Trojan address type: IPv4 (`0x01`).
pub const WIRE_ATYP_IPV4: u8 = 0x01;
/// SOCKS5 / Trojan address type: Domain name (`0x03`).
pub const WIRE_ATYP_DOMAIN: u8 = 0x03;
/// SOCKS5 / Trojan address type: IPv6 (`0x04`).
pub const WIRE_ATYP_IPV6: u8 = 0x04;

/// Errors returned while encoding or decoding UDP proxy datagram frames.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UdpCodecError {
    #[error("UDP datagram frame too short: {0} bytes")]
    TooShort(usize),

    #[error("non-zero SOCKS5 UDP RSV field: {0:#06x}")]
    InvalidReserved(u16),

    #[error("SOCKS5 UDP fragmentation is not supported (FRAG={0:#04x})")]
    FragmentationUnsupported(u8),

    #[error("unsupported address type {0:#04x}")]
    UnsupportedAddressType(u8),

    #[error("domain name cannot be empty")]
    EmptyDomain,

    #[error("domain name exceeds 255 bytes ({0} bytes)")]
    DomainTooLong(usize),

    #[error("non-UTF8 domain name")]
    InvalidDomainUtf8,

    #[error("invalid target domain: {0}")]
    InvalidDomain(#[from] AddressParseError),

    #[error("UDP payload exceeds maximum size of {MAX_UDP_PACKET_SIZE} bytes ({0} bytes)")]
    PayloadTooLarge(usize),
}

/// Decoded SOCKS5 UDP datagram request/response (RFC 1928 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5UdpPacket<'a> {
    pub target: TargetAddr,
    pub payload: &'a [u8],
}

/// Encodes `[ATYP][DST.ADDR][DST.PORT]` into `buf`.
pub fn encode_wire_target(buf: &mut Vec<u8>, target: &TargetAddr) -> Result<(), UdpCodecError> {
    match &target.host {
        TargetHost::Ip(IpAddr::V4(v4)) => {
            buf.push(WIRE_ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        TargetHost::Ip(IpAddr::V6(v6)) => {
            buf.push(WIRE_ATYP_IPV6);
            buf.extend_from_slice(&v6.octets());
        }
        TargetHost::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() {
                return Err(UdpCodecError::EmptyDomain);
            }
            if bytes.len() > 255 {
                return Err(UdpCodecError::DomainTooLong(bytes.len()));
            }
            buf.push(WIRE_ATYP_DOMAIN);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
        }
    }
    buf.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

/// Decodes `[ATYP][DST.ADDR][DST.PORT]` from `buf`, returning `(TargetAddr, bytes_consumed)`.
pub fn decode_wire_target(buf: &[u8]) -> Result<(TargetAddr, usize), UdpCodecError> {
    if buf.is_empty() {
        return Err(UdpCodecError::TooShort(0));
    }

    let atyp = buf[0];
    let (host, port_offset) = match atyp {
        WIRE_ATYP_IPV4 => {
            if buf.len() < 1 + 4 + 2 {
                return Err(UdpCodecError::TooShort(buf.len()));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            (TargetHost::Ip(IpAddr::V4(ip)), 5)
        }
        WIRE_ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Err(UdpCodecError::TooShort(buf.len()));
            }
            let len = buf[1] as usize;
            if len == 0 {
                return Err(UdpCodecError::EmptyDomain);
            }
            if buf.len() < 2 + len + 2 {
                return Err(UdpCodecError::TooShort(buf.len()));
            }
            let domain_str = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| UdpCodecError::InvalidDomainUtf8)?;
            let host = TargetHost::parse(domain_str)?;
            if !matches!(host, TargetHost::Domain(_)) && !matches!(host, TargetHost::Ip(_)) {
                return Err(UdpCodecError::EmptyDomain);
            }
            (host, 2 + len)
        }
        WIRE_ATYP_IPV6 => {
            if buf.len() < 1 + 16 + 2 {
                return Err(UdpCodecError::TooShort(buf.len()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (TargetHost::Ip(IpAddr::V6(Ipv6Addr::from(octets))), 17)
        }
        other => return Err(UdpCodecError::UnsupportedAddressType(other)),
    };

    let port = u16::from_be_bytes([buf[port_offset], buf[port_offset + 1]]);
    Ok((TargetAddr::new(host, port), port_offset + 2))
}

/// Reads `[ATYP][ADDR][PORT]` from an async stream.
///
/// Returns `Ok(None)` only if EOF occurs cleanly before reading the `ATYP` byte.
pub async fn read_wire_target<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<TargetAddr>, Error> {
    let mut atyp_buf = [0u8; 1];
    match reader.read_exact(&mut atyp_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    let host = match atyp_buf[0] {
        WIRE_ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        WIRE_ATYP_DOMAIN => {
            let len = reader.read_u8().await? as usize;
            if len == 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "empty domain in wire address",
                ));
            }
            let mut domain_buf = vec![0u8; len];
            reader.read_exact(&mut domain_buf).await?;
            let domain_str = String::from_utf8(domain_buf).map_err(|e| {
                Error::new(
                    ErrorKind::InvalidData,
                    format!("non-UTF8 domain in wire address: {e}"),
                )
            })?;
            TargetHost::parse(&domain_str).map_err(|e| {
                Error::new(
                    ErrorKind::InvalidData,
                    format!("invalid domain in wire address: {e}"),
                )
            })?
        }
        WIRE_ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            TargetHost::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        other => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("unsupported wire address type: {other:#04x}"),
            ));
        }
    };

    let mut port_buf = [0u8; 2];
    reader.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    Ok(Some(TargetAddr::new(host, port)))
}

/// Decodes a SOCKS5 UDP datagram frame (RFC 1928 §7):
/// `[RSV(2)=0x0000][FRAG(1)=0x00][ATYP(1)][DST.ADDR][DST.PORT(2)][DATA]`.
pub fn decode_socks5_udp_packet(buf: &[u8]) -> Result<Socks5UdpPacket<'_>, UdpCodecError> {
    if buf.len() < 4 {
        return Err(UdpCodecError::TooShort(buf.len()));
    }

    let rsv = u16::from_be_bytes([buf[0], buf[1]]);
    if rsv != 0 {
        return Err(UdpCodecError::InvalidReserved(rsv));
    }

    let frag = buf[2];
    if frag != 0 {
        return Err(UdpCodecError::FragmentationUnsupported(frag));
    }

    let (target, addr_len) = decode_wire_target(&buf[3..])?;
    let payload = &buf[3 + addr_len..];
    Ok(Socks5UdpPacket { target, payload })
}

/// Encodes a SOCKS5 UDP datagram frame (RFC 1928 §7).
pub fn encode_socks5_udp_packet(
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>, UdpCodecError> {
    if payload.len() > MAX_UDP_PACKET_SIZE {
        return Err(UdpCodecError::PayloadTooLarge(payload.len()));
    }
    let mut buf = Vec::with_capacity(3 + 32 + payload.len());
    buf.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(1)
    encode_wire_target(&mut buf, target)?;
    if buf.len() + payload.len() > MAX_UDP_PACKET_SIZE {
        return Err(UdpCodecError::PayloadTooLarge(buf.len() + payload.len()));
    }
    buf.extend_from_slice(payload);
    Ok(buf)
}

/// Encodes a single Trojan UDP packet frame:
/// `[ATYP(1)][DST.ADDR][DST.PORT(2)][Length(2)][CRLF(2)][Payload]`.
pub fn encode_trojan_udp_packet(
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>, UdpCodecError> {
    let len_u16 =
        u16::try_from(payload.len()).map_err(|_| UdpCodecError::PayloadTooLarge(payload.len()))?;
    let mut buf = Vec::with_capacity(32 + 4 + payload.len());
    encode_wire_target(&mut buf, target)?;
    buf.extend_from_slice(&len_u16.to_be_bytes());
    buf.extend_from_slice(b"\r\n");
    buf.extend_from_slice(payload);
    Ok(buf)
}

/// Reads a single Trojan UDP packet frame from a TLS stream.
///
/// Returns `Ok(None)` on clean EOF before reading the next packet's `ATYP`.
pub async fn read_trojan_udp_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(TargetAddr, Vec<u8>)>, Error> {
    let Some(target) = read_wire_target(reader).await? else {
        return Ok(None);
    };

    let mut len_crlf = [0u8; 4];
    reader.read_exact(&mut len_crlf).await?;
    let len = u16::from_be_bytes([len_crlf[0], len_crlf[1]]) as usize;
    if &len_crlf[2..4] != b"\r\n" {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "missing CRLF in Trojan UDP packet frame",
        ));
    }

    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }

    Ok(Some((target, payload)))
}

/// Resolves a `TargetAddr` to a concrete `SocketAddr` for direct UDP dispatch within `timeout`.
pub async fn resolve_udp_target(
    target: &TargetAddr,
    timeout: Duration,
) -> Result<SocketAddr, Error> {
    resolve_udp_target_with_resolver(
        target,
        timeout,
        &Resolver::system_default(),
        ResolvePurpose::DirectTarget,
    )
    .await
}

/// Resolves a `TargetAddr` to a concrete `SocketAddr` using the supplied [`Resolver`].
pub async fn resolve_udp_target_with_resolver(
    target: &TargetAddr,
    timeout: Duration,
    resolver: &Arc<Resolver>,
    purpose: ResolvePurpose,
) -> Result<SocketAddr, Error> {
    match &target.host {
        TargetHost::Ip(ip) => Ok(SocketAddr::new(*ip, target.port)),
        TargetHost::Domain(_) => {
            let deadline = Instant::now() + timeout;
            let addrs =
                tokio::time::timeout_at(deadline, resolver.resolve_socket_addrs(target, purpose))
                    .await
                    .map_err(|_| {
                        Error::new(
                            ErrorKind::TimedOut,
                            format!("UDP DNS resolution timed out for {target}"),
                        )
                    })??;

            // Prefer IPv4 if available when dual-stack records exist, falling back to first resolved IP.
            let mut first = None;
            for addr in addrs {
                if first.is_none() {
                    first = Some(addr);
                }
                if addr.is_ipv4() {
                    return Ok(addr);
                }
            }

            first.ok_or_else(|| {
                Error::new(
                    ErrorKind::NotFound,
                    format!("UDP DNS resolution returned 0 addresses for {target}"),
                )
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};

    fn run_async<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn test_socks5_udp_roundtrip_all_atyp() {
        let cases = vec![
            TargetAddr::from_ip(Ipv4Addr::new(198, 51, 100, 10), 53),
            TargetAddr::from_ip(Ipv6Addr::LOCALHOST, 5353),
            TargetAddr::from_domain("dns.example.org", 443).unwrap(),
        ];

        for target in cases {
            let payload = b"hello-udp-payload";
            let encoded = encode_socks5_udp_packet(&target, payload).unwrap();
            let decoded = decode_socks5_udp_packet(&encoded).unwrap();
            assert_eq!(decoded.target, target);
            assert_eq!(decoded.payload, payload);
        }
    }

    #[test]
    fn test_socks5_udp_rejects_fragmented_and_nonzero_rsv() {
        // FRAG = 0x01
        let fragmented = [0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0x00, 0x35, b'a'];
        assert_eq!(
            decode_socks5_udp_packet(&fragmented).unwrap_err(),
            UdpCodecError::FragmentationUnsupported(1)
        );

        // RSV = 0x0001
        let bad_rsv = [0x00, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x35, b'a'];
        assert_eq!(
            decode_socks5_udp_packet(&bad_rsv).unwrap_err(),
            UdpCodecError::InvalidReserved(1)
        );

        // Too short
        assert_eq!(
            decode_socks5_udp_packet(&[0x00, 0x00, 0x00]).unwrap_err(),
            UdpCodecError::TooShort(3)
        );
    }

    #[test]
    fn test_trojan_udp_roundtrip_stream() {
        run_async(async {
            let (mut tx, mut rx) = duplex(4096);

            let t1 = TargetAddr::from_ip(Ipv4Addr::new(127, 0, 0, 1), 9999);
            let t2 = TargetAddr::from_domain("udp.example.org", 53).unwrap();
            let t3 = TargetAddr::from_ip(Ipv6Addr::LOCALHOST, 1234);

            let f1 = encode_trojan_udp_packet(&t1, b"pkt-1").unwrap();
            let f2 = encode_trojan_udp_packet(&t2, b"").unwrap();
            let f3 = encode_trojan_udp_packet(&t3, b"pkt-3-ipv6").unwrap();

            tx.write_all(&f1).await.unwrap();
            tx.write_all(&f2).await.unwrap();
            tx.write_all(&f3).await.unwrap();
            tx.shutdown().await.unwrap();

            assert_eq!(
                read_trojan_udp_packet(&mut rx).await.unwrap(),
                Some((t1, b"pkt-1".to_vec()))
            );
            assert_eq!(
                read_trojan_udp_packet(&mut rx).await.unwrap(),
                Some((t2, b"".to_vec()))
            );
            assert_eq!(
                read_trojan_udp_packet(&mut rx).await.unwrap(),
                Some((t3, b"pkt-3-ipv6".to_vec()))
            );
            assert_eq!(read_trojan_udp_packet(&mut rx).await.unwrap(), None);
        });
    }

    #[test]
    fn test_trojan_udp_rejects_bad_crlf() {
        run_async(async {
            let (mut tx, mut rx) = duplex(256);
            // IPv4 target + length 3 + bad delimiter XX + payload
            tx.write_all(&[
                0x01, 127, 0, 0, 1, 0x00, 0x35, 0x00, 0x03, b'X', b'X', b'a', b'b', b'c',
            ])
            .await
            .unwrap();
            tx.shutdown().await.unwrap();

            let err = read_trojan_udp_packet(&mut rx).await.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        });
    }
}
