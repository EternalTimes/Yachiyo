// SPDX-License-Identifier: AGPL-3.0-only

//! Outbound HTTP CONNECT proxy dialer (RFC 9110 §9.3.6) with optional HTTP Basic authentication
//! (RFC 7617), credential redaction, bounded response header parsing, and pipelined payload
//! preservation.

use std::fmt;
use std::io::{Error, ErrorKind};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::address::{TargetAddr, TargetHost};
use crate::forward::OutboundStream;
use crate::outbound::DirectDialer;
use crate::resolver::{ResolvePurpose, Resolver};

/// Maximum response header block size accepted from an upstream HTTP proxy (8 KiB).
pub const MAX_HTTP_PROXY_RESPONSE_BYTES: usize = 8192;

/// Authentication configuration for an upstream HTTP proxy.
#[derive(Clone, PartialEq, Eq)]
pub enum HttpAuth {
    None,
    Basic { username: String, password: String },
}

impl fmt::Debug for HttpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Configuration for an upstream HTTP CONNECT outbound node (`type: http`).
#[derive(Clone, PartialEq, Eq)]
pub struct HttpOutboundConfig {
    pub server: TargetAddr,
    pub auth: HttpAuth,
}

impl fmt::Debug for HttpOutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpOutboundConfig")
            .field("server", &self.server)
            .field("auth", &self.auth)
            .finish()
    }
}

/// Standard RFC 4648 Base64 encoder (pure Rust, zero extra dependencies).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn format_authority(target: &TargetAddr) -> String {
    match &target.host {
        TargetHost::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{}", target.port),
        TargetHost::Ip(IpAddr::V4(v4)) => format!("{v4}:{}", target.port),
        TargetHost::Domain(dom) => format!("{dom}:{}", target.port),
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some((pos, 2));
    }
    None
}

/// Asynchronous HTTP CONNECT outbound dialer.
pub struct HttpDialer;

impl HttpDialer {
    /// Connects through an upstream HTTP CONNECT proxy using the system resolver.
    pub async fn dial(
        cfg: &HttpOutboundConfig,
        target: &TargetAddr,
        connect_timeout: Duration,
    ) -> Result<OutboundStream, Error> {
        Self::dial_with_resolver(cfg, target, connect_timeout, Resolver::system_default()).await
    }

    /// Connects through an upstream HTTP CONNECT proxy using `resolver` with isolated
    /// [`ResolvePurpose::Bootstrap`] resolution for the proxy server address.
    pub async fn dial_with_resolver(
        cfg: &HttpOutboundConfig,
        target: &TargetAddr,
        connect_timeout: Duration,
        resolver: Arc<Resolver>,
    ) -> Result<OutboundStream, Error> {
        let deadline = Instant::now() + connect_timeout;

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                ErrorKind::TimedOut,
                format!("connect timeout exceeded before dialing {}", cfg.server),
            ));
        }

        let mut stream = DirectDialer::new(remaining)
            .with_resolver(resolver, ResolvePurpose::Bootstrap)
            .dial(&cfg.server)
            .await?;

        let authority = format_authority(target);
        let mut request = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let HttpAuth::Basic { username, password } = &cfg.auth {
            let token = encode_base64(format!("{username}:{password}").as_bytes());
            request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        request.push_str("\r\n");

        tokio::time::timeout_at(deadline, stream.write_all(request.as_bytes()))
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::TimedOut,
                    format!("timed out writing HTTP CONNECT request to {}", cfg.server),
                )
            })??;
        tokio::time::timeout_at(deadline, stream.flush())
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::TimedOut,
                    format!("timed out flushing HTTP CONNECT request to {}", cfg.server),
                )
            })??;

        // Read bounded HTTP response header while preserving any trailing pipelined bytes.
        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 1024];
        let (delim_pos, delim_len) = loop {
            if let Some(delim) = find_header_end(&buf) {
                if delim.0 > MAX_HTTP_PROXY_RESPONSE_BYTES {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "upstream HTTP proxy response header exceeded 8 KiB limit",
                    ));
                }
                break delim;
            }
            if buf.len() >= MAX_HTTP_PROXY_RESPONSE_BYTES {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "upstream HTTP proxy response header exceeded 8 KiB limit",
                ));
            }
            let to_read = (MAX_HTTP_PROXY_RESPONSE_BYTES - buf.len()).min(tmp.len());
            let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp[..to_read]))
                .await
                .map_err(|_| {
                    Error::new(
                        ErrorKind::TimedOut,
                        format!(
                            "timed out waiting for HTTP CONNECT reply from {}",
                            cfg.server
                        ),
                    )
                })??;
            if n == 0 {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    format!("upstream HTTP proxy {} closed before response", cfg.server),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let header_bytes = &buf[..delim_pos];
        let residual = buf[delim_pos + delim_len..].to_vec();

        let status_line_bytes = match header_bytes.iter().position(|&b| b == b'\n') {
            Some(pos) if pos > 0 && header_bytes[pos - 1] == b'\r' => &header_bytes[..pos - 1],
            Some(pos) => &header_bytes[..pos],
            None => header_bytes,
        };
        let status_line = std::str::from_utf8(status_line_bytes).map_err(|_| {
            Error::new(
                ErrorKind::InvalidData,
                "upstream HTTP proxy returned non-UTF-8 status line",
            )
        })?;

        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("upstream HTTP proxy returned invalid protocol version '{version}'"),
            ));
        }
        let status_code: u16 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                format!("upstream HTTP proxy returned malformed status line '{status_line}'"),
            )
        })?;

        if !(200..300).contains(&status_code) {
            let kind = match status_code {
                403 | 407 => ErrorKind::PermissionDenied,
                504 => ErrorKind::TimedOut,
                502 | 503 => ErrorKind::ConnectionRefused,
                _ => ErrorKind::Other,
            };
            return Err(Error::new(
                kind,
                format!(
                    "upstream HTTP proxy {} rejected CONNECT to {} with status {}",
                    cfg.server, authority, status_code
                ),
            ));
        }

        Ok(OutboundStream::with_prefix(stream, residual))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn test_encode_base64_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"alice:s3cr3t"), "YWxpY2U6czNjcjN0");
    }

    #[test]
    fn test_http_outbound_debug_redacts_password() {
        let cfg = HttpOutboundConfig {
            server: "127.0.0.1:8080".parse().unwrap(),
            auth: HttpAuth::Basic {
                username: "alice".to_string(),
                password: "very-secret-password".to_string(),
            },
        };
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("alice"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("very-secret-password"));
    }

    #[tokio::test]
    async fn test_http_dialer_basic_auth_and_pipelined_response_preservation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            assert!(req.contains("Proxy-Authorization: Basic YWxpY2U6czNjcjN0\r\n"));

            // Send 200 header + early server banner in a single write
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEARLY-BANNER")
                .await
                .unwrap();
            let mut echo = [0u8; 64];
            let m = sock.read(&mut echo).await.unwrap();
            sock.write_all(&echo[..m]).await.unwrap();
        });

        let cfg = HttpOutboundConfig {
            server: TargetAddr::from(proxy_addr),
            auth: HttpAuth::Basic {
                username: "alice".to_string(),
                password: "s3cr3t".to_string(),
            },
        };
        let target: TargetAddr = "example.com:443".parse().unwrap();
        let mut stream = HttpDialer::dial(&cfg, &target, Duration::from_secs(3))
            .await
            .unwrap();

        let mut banner = [0u8; 12];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"EARLY-BANNER");

        stream.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"ping");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_http_dialer_407_returns_permission_denied() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await;
        });

        let cfg = HttpOutboundConfig {
            server: TargetAddr::from(proxy_addr),
            auth: HttpAuth::None,
        };
        let target: TargetAddr = "example.com:443".parse().unwrap();
        let err = HttpDialer::dial(&cfg, &target, Duration::from_secs(3))
            .await
            .expect_err("407 must fail");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }
}
