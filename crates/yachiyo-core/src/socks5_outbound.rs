// SPDX-License-Identifier: AGPL-3.0-only

//! Outbound SOCKS5 TCP dialer (RFC 1928 & RFC 1929) and outbound registry.

use std::fmt;
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::address::{TargetAddr, TargetHost};
use crate::outbound::DirectDialer;
use crate::resolver::{ResolvePurpose, Resolver};
use crate::udp::encode_wire_target;

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USER_PASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const USERPASS_SUBNEG_VERSION: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Authentication configuration for an outbound SOCKS5 server.
#[derive(Clone, PartialEq, Eq)]
pub enum Socks5Auth {
    /// No authentication (`0x00`).
    None,
    /// Username/password authentication per RFC 1929 (`0x02`).
    UsernamePassword { username: String, password: String },
}

impl fmt::Debug for Socks5Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::UsernamePassword { username, .. } => f
                .debug_struct("UsernamePassword")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Configuration for a SOCKS5 TCP outbound node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5OutboundConfig {
    pub server: TargetAddr,
    pub auth: Socks5Auth,
}

pub use crate::group::{OutboundRegistry, OutboundTarget, ResolvedOutbound};

/// Active upstream SOCKS5 UDP association returned by [`Socks5Dialer::associate_udp`].
///
/// Dropping `control_stream` signals the upstream SOCKS5 server to terminate the UDP relay.
#[derive(Debug)]
pub struct Socks5UdpAssociation {
    pub control_stream: TcpStream,
    pub relay_addr: SocketAddr,
}

/// Outbound SOCKS5 TCP & UDP dialer (RFC 1928 + RFC 1929).
pub struct Socks5Dialer;

impl Socks5Dialer {
    /// Connects to `cfg.server`, performs SOCKS5 handshake/auth, and issues a `CONNECT`
    /// request for `target` within the total `connect_timeout` budget.
    pub async fn dial(
        cfg: &Socks5OutboundConfig,
        target: &TargetAddr,
        connect_timeout: Duration,
    ) -> Result<TcpStream, Error> {
        Self::dial_with_resolver(cfg, target, connect_timeout, Resolver::system_default()).await
    }

    /// Same as [`Self::dial`], resolving `cfg.server` with [`ResolvePurpose::Bootstrap`].
    pub async fn dial_with_resolver(
        cfg: &Socks5OutboundConfig,
        target: &TargetAddr,
        connect_timeout: Duration,
        resolver: Arc<Resolver>,
    ) -> Result<TcpStream, Error> {
        let deadline = Instant::now() + connect_timeout;

        match tokio::time::timeout_at(
            deadline,
            Self::request_inner(cfg, CMD_CONNECT, target, deadline, resolver),
        )
        .await
        {
            Ok(Ok((stream, _))) => {
                tracing::info!(
                    target = %target,
                    server = %cfg.server,
                    "outbound SOCKS5 connection established"
                );
                Ok(stream)
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(Error::new(
                ErrorKind::TimedOut,
                format!(
                    "SOCKS5 outbound dial to {target} via {} timed out after {:?}",
                    cfg.server, connect_timeout
                ),
            )),
        }
    }

    /// Connects to `cfg.server`, performs SOCKS5 handshake/auth, and issues `UDP ASSOCIATE` (`0x03`).
    pub async fn associate_udp(
        cfg: &Socks5OutboundConfig,
        connect_timeout: Duration,
    ) -> Result<Socks5UdpAssociation, Error> {
        Self::associate_udp_with_resolver(cfg, connect_timeout, Resolver::system_default()).await
    }

    /// Same as [`Self::associate_udp`], resolving `cfg.server` with [`ResolvePurpose::Bootstrap`].
    pub async fn associate_udp_with_resolver(
        cfg: &Socks5OutboundConfig,
        connect_timeout: Duration,
        resolver: Arc<Resolver>,
    ) -> Result<Socks5UdpAssociation, Error> {
        let deadline = Instant::now() + connect_timeout;
        let wildcard = TargetAddr::from_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

        match tokio::time::timeout_at(
            deadline,
            Self::request_inner(cfg, CMD_UDP_ASSOCIATE, &wildcard, deadline, resolver),
        )
        .await
        {
            Ok(Ok((control_stream, bound_addr))) => {
                let mut relay_addr = match bound_addr.host {
                    TargetHost::Ip(ip) => SocketAddr::new(ip, bound_addr.port),
                    TargetHost::Domain(_) => {
                        let peer_ip = control_stream.peer_addr()?.ip();
                        SocketAddr::new(peer_ip, bound_addr.port)
                    }
                };
                if relay_addr.ip().is_unspecified() {
                    let peer_ip = control_stream.peer_addr()?.ip();
                    relay_addr.set_ip(peer_ip);
                }
                if relay_addr.port() == 0 {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "SOCKS5 server returned port 0 for UDP ASSOCIATE",
                    ));
                }

                tracing::info!(
                    server = %cfg.server,
                    relay = %relay_addr,
                    "outbound SOCKS5 UDP association established"
                );
                Ok(Socks5UdpAssociation {
                    control_stream,
                    relay_addr,
                })
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(Error::new(
                ErrorKind::TimedOut,
                format!(
                    "SOCKS5 outbound UDP ASSOCIATE via {} timed out after {:?}",
                    cfg.server, connect_timeout
                ),
            )),
        }
    }

    async fn request_inner(
        cfg: &Socks5OutboundConfig,
        cmd: u8,
        target: &TargetAddr,
        deadline: Instant,
        resolver: Arc<Resolver>,
    ) -> Result<(TcpStream, TargetAddr), Error> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let mut stream = DirectDialer::new(remaining)
            .with_resolver(resolver, ResolvePurpose::Bootstrap)
            .dial(&cfg.server)
            .await?;

        // 1. Method negotiation
        let offered_method = match &cfg.auth {
            Socks5Auth::None => AUTH_NONE,
            Socks5Auth::UsernamePassword { .. } => AUTH_USER_PASS,
        };
        stream
            .write_all(&[SOCKS5_VERSION, 0x01, offered_method])
            .await?;

        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await?;
        if method_resp[0] != SOCKS5_VERSION {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("unexpected SOCKS version 0x{:02x}", method_resp[0]),
            ));
        }
        if method_resp[1] == AUTH_NO_ACCEPTABLE || method_resp[1] != offered_method {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "SOCKS5 server rejected authentication method (selected 0x{:02x})",
                    method_resp[1]
                ),
            ));
        }

        // 2. RFC 1929 username/password subnegotiation if configured
        if let Socks5Auth::UsernamePassword { username, password } = &cfg.auth {
            let u_bytes = username.as_bytes();
            let p_bytes = password.as_bytes();
            if u_bytes.is_empty()
                || u_bytes.len() > 255
                || p_bytes.is_empty()
                || p_bytes.len() > 255
            {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "SOCKS5 username and password must each be 1..=255 bytes",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
            auth_req.push(USERPASS_SUBNEG_VERSION);
            auth_req.push(u_bytes.len() as u8);
            auth_req.extend_from_slice(u_bytes);
            auth_req.push(p_bytes.len() as u8);
            auth_req.extend_from_slice(p_bytes);
            stream.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[0] != USERPASS_SUBNEG_VERSION || auth_resp[1] != 0x00 {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "SOCKS5 username/password authentication failed",
                ));
            }
        }

        // 3. Send request (CONNECT or UDP ASSOCIATE)
        let mut req = Vec::with_capacity(32);
        req.push(SOCKS5_VERSION);
        req.push(cmd);
        req.push(0x00); // RSV
        encode_wire_target(&mut req, target).map_err(|e| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("invalid SOCKS5 target address: {e}"),
            )
        })?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        // 4. Read reply
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != SOCKS5_VERSION {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("unexpected SOCKS5 reply version 0x{:02x}", hdr[0]),
            ));
        }

        // Parse bound address regardless of rep so stream framing stays clean.
        let bnd_host = match hdr[3] {
            ATYP_IPV4 => {
                let mut octets = [0u8; 4];
                stream.read_exact(&mut octets).await?;
                TargetHost::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            ATYP_IPV6 => {
                let mut octets = [0u8; 16];
                stream.read_exact(&mut octets).await?;
                TargetHost::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            ATYP_DOMAIN => {
                let len = stream.read_u8().await? as usize;
                let mut domain_buf = vec![0u8; len];
                stream.read_exact(&mut domain_buf).await?;
                let domain_str = String::from_utf8(domain_buf).map_err(|e| {
                    Error::new(
                        ErrorKind::InvalidData,
                        format!("non-UTF8 SOCKS5 reply domain: {e}"),
                    )
                })?;
                TargetHost::parse(&domain_str).map_err(|e| {
                    Error::new(
                        ErrorKind::InvalidData,
                        format!("invalid SOCKS5 reply domain: {e}"),
                    )
                })?
            }
            other => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("unexpected SOCKS5 reply ATYP 0x{other:02x}"),
                ));
            }
        };
        let mut port_buf = [0u8; 2];
        stream.read_exact(&mut port_buf).await?;
        let bnd_port = u16::from_be_bytes(port_buf);

        if hdr[1] != 0x00 {
            return Err(map_rep_to_io_error(hdr[1], target));
        }

        Ok((stream, TargetAddr::new(bnd_host, bnd_port)))
    }
}

fn map_rep_to_io_error(rep: u8, target: &TargetAddr) -> Error {
    let kind = match rep {
        0x02 => ErrorKind::PermissionDenied,
        0x03 => ErrorKind::NetworkUnreachable,
        0x04 => ErrorKind::HostUnreachable,
        0x05 => ErrorKind::ConnectionRefused,
        0x06 => ErrorKind::TimedOut,
        _ => ErrorKind::Other,
    };
    Error::new(
        kind,
        format!("SOCKS5 outbound CONNECT to {target} failed with REP 0x{rep:02x}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn run_async<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn test_socks5_auth_debug_redacts_password() {
        let auth = Socks5Auth::UsernamePassword {
            username: "alice".to_string(),
            password: "super-secret-password".to_string(),
        };
        let dbg = format!("{auth:?}");
        assert!(dbg.contains("alice"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-password"));
    }

    #[test]
    fn test_socks5_dialer_no_auth_and_domain_target() {
        run_async(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut auth_hdr = [0u8; 3];
                sock.read_exact(&mut auth_hdr).await.unwrap();
                assert_eq!(auth_hdr, [0x05, 0x01, 0x00]);
                sock.write_all(&[0x05, 0x00]).await.unwrap();

                let mut req_hdr = [0u8; 4];
                sock.read_exact(&mut req_hdr).await.unwrap();
                assert_eq!(req_hdr, [0x05, 0x01, 0x00, 0x03]);
                let len = sock.read_u8().await.unwrap() as usize;
                let mut dom = vec![0u8; len];
                sock.read_exact(&mut dom).await.unwrap();
                assert_eq!(dom, b"example.com");
                let mut port = [0u8; 2];
                sock.read_exact(&mut port).await.unwrap();
                assert_eq!(u16::from_be_bytes(port), 443);

                sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();

                let mut msg = [0u8; 4];
                sock.read_exact(&mut msg).await.unwrap();
                assert_eq!(&msg, b"ping");
                sock.write_all(b"pong").await.unwrap();
            });

            let cfg = Socks5OutboundConfig {
                server: TargetAddr::from(server_addr),
                auth: Socks5Auth::None,
            };
            let target = TargetAddr::new(TargetHost::Domain("example.com".to_string()), 443);
            let mut stream = Socks5Dialer::dial(&cfg, &target, Duration::from_secs(5))
                .await
                .unwrap();

            stream.write_all(b"ping").await.unwrap();
            let mut resp = [0u8; 4];
            stream.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong");

            server_task.await.unwrap();
        });
    }

    #[test]
    fn test_socks5_dialer_userpass_auth_success_and_failure() {
        run_async(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let mut auth_hdr = [0u8; 3];
                    sock.read_exact(&mut auth_hdr).await.unwrap();
                    assert_eq!(auth_hdr, [0x05, 0x01, 0x02]);
                    sock.write_all(&[0x05, 0x02]).await.unwrap();

                    let ver = sock.read_u8().await.unwrap();
                    assert_eq!(ver, 0x01);
                    let ulen = sock.read_u8().await.unwrap() as usize;
                    let mut uname = vec![0u8; ulen];
                    sock.read_exact(&mut uname).await.unwrap();
                    let plen = sock.read_u8().await.unwrap() as usize;
                    let mut pass = vec![0u8; plen];
                    sock.read_exact(&mut pass).await.unwrap();

                    if uname == b"demo-user" && pass == b"demo-pass" {
                        sock.write_all(&[0x01, 0x00]).await.unwrap();
                        let mut req = [0u8; 10];
                        sock.read_exact(&mut req).await.unwrap();
                        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await
                            .unwrap();
                    } else {
                        sock.write_all(&[0x01, 0x01]).await.unwrap();
                    }
                }
            });

            let target: TargetAddr = "192.0.2.10:80".parse().unwrap();

            let good_cfg = Socks5OutboundConfig {
                server: TargetAddr::from(server_addr),
                auth: Socks5Auth::UsernamePassword {
                    username: "demo-user".to_string(),
                    password: "demo-pass".to_string(),
                },
            };
            assert!(
                Socks5Dialer::dial(&good_cfg, &target, Duration::from_secs(5))
                    .await
                    .is_ok()
            );

            let bad_cfg = Socks5OutboundConfig {
                server: TargetAddr::from(server_addr),
                auth: Socks5Auth::UsernamePassword {
                    username: "demo-user".to_string(),
                    password: "wrong-password".to_string(),
                },
            };
            let err = Socks5Dialer::dial(&bad_cfg, &target, Duration::from_secs(5))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);

            server_task.await.unwrap();
        });
    }

    #[test]
    fn test_socks5_dialer_rep_error_mapping() {
        run_async(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut auth_hdr = [0u8; 3];
                sock.read_exact(&mut auth_hdr).await.unwrap();
                sock.write_all(&[0x05, 0x00]).await.unwrap();
                let mut req = [0u8; 10];
                sock.read_exact(&mut req).await.unwrap();
                // REP = 0x05 Connection Refused
                sock.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            });

            let cfg = Socks5OutboundConfig {
                server: TargetAddr::from(server_addr),
                auth: Socks5Auth::None,
            };
            let target: TargetAddr = "192.0.2.10:80".parse().unwrap();
            let err = Socks5Dialer::dial(&cfg, &target, Duration::from_secs(5))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConnectionRefused);

            server_task.await.unwrap();
        });
    }

    #[test]
    fn test_socks5_dialer_associate_udp_unspecified_fallback() {
        run_async(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut auth_hdr = [0u8; 3];
                sock.read_exact(&mut auth_hdr).await.unwrap();
                sock.write_all(&[0x05, 0x00]).await.unwrap();

                let mut req = [0u8; 10];
                sock.read_exact(&mut req).await.unwrap();
                assert_eq!(req[0], 0x05);
                assert_eq!(req[1], 0x03); // CMD_UDP_ASSOCIATE

                // Return 0.0.0.0:45678 to verify fallback to control peer IP (127.0.0.1)
                let port: u16 = 45678;
                let mut rep = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0];
                rep.extend_from_slice(&port.to_be_bytes());
                sock.write_all(&rep).await.unwrap();
            });

            let cfg = Socks5OutboundConfig {
                server: TargetAddr::from(server_addr),
                auth: Socks5Auth::None,
            };
            let assoc = Socks5Dialer::associate_udp(&cfg, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(
                assoc.relay_addr,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45678)
            );
            drop(assoc);
            server_task.await.unwrap();
        });
    }
}
