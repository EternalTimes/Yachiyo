// SPDX-License-Identifier: AGPL-3.0-only

//! Tier 12: M3.3 Plain HTTP Proxy Forwarding, HTTP Outbound (RFC 9110 CONNECT + Basic Auth),
//! Extended Routing Rules (`DOMAIN-KEYWORD`, `NETWORK`, `DST-PORT`, `SRC-PORT`, `SRC-IP-CIDR`),
//! and `REJECT-DROP` silent termination end-to-end tests.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use yachiyo_core::{TargetAddr, decode_socks5_udp_packet, encode_socks5_udp_packet};
use yachiyo_e2e::client::{
    TargetDestination, http_connect, read_http_response, socks5_connect, socks5_constants,
    socks5_handshake_raw, socks5_send_raw_request, verify_bidirectional_echo,
};
use yachiyo_e2e::echo::{EchoMode, EchoServer};
use yachiyo_e2e::proxy::{ProxyConfig, ProxyProcess};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn write(prefix: &str, content: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "yachiyo-t12-{prefix}-{}-{id}.yaml",
            std::process::id()
        ));
        std::fs::write(&path, content).expect("write temp config");
        Self { path }
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Starts a minimal local HTTP origin server that echoes the received raw request headers and body
/// in a `200 OK` HTTP/1.1 response, allowing inspection of rewritten origin-form lines and stripped
/// hop-by-hop headers.
async fn spawn_http_echo_origin() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(2048);
                let mut tmp = [0u8; 1024];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };

                // If Content-Length is present, read the full body as well.
                let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len: usize = head_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);

                while buf.len() < header_end + content_len {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }

                let body = String::from_utf8_lossy(&buf).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, handle)
}

/// Starts a mock upstream HTTP CONNECT proxy server with optional required Basic auth token.
async fn spawn_mock_http_connect_proxy(
    expected_basic_token: Option<&'static str>,
) -> (SocketAddr, Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicU64::new(0));
    let accepted_clone = Arc::clone(&accepted);

    let handle = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let accepted_inner = Arc::clone(&accepted_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                let header_end = loop {
                    match client.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]);
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let authority = parts.next().unwrap_or("");
                if method != "CONNECT" || authority.is_empty() {
                    let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    return;
                }

                if let Some(token) = expected_basic_token {
                    let expected_header = format!("Basic {token}");
                    let authed = head.lines().any(|l| {
                        l.split_once(':').is_some_and(|(k, v)| {
                            k.trim().eq_ignore_ascii_case("proxy-authorization")
                                && v.trim() == expected_header
                        })
                    });
                    if !authed {
                        let _ = client
                            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                            .await;
                        return;
                    }
                }

                let mut upstream = match TcpStream::connect(authority).await {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                        return;
                    }
                };

                accepted_inner.fetch_add(1, Ordering::Relaxed);
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let leftover = &buf[header_end..];
                if !leftover.is_empty() {
                    let _ = upstream.write_all(leftover).await;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (addr, accepted, handle)
}

#[tokio::test]
async fn test_plain_http_proxy_get_and_post_forwarding_strips_hop_headers() {
    let (origin_addr, _origin_task) = spawn_http_echo_origin().await;
    let proxy_addr = ProxyProcess::get_available_addr();
    let proxy = match ProxyProcess::start_or_skip(ProxyConfig {
        mixed_addr: Some(proxy_addr),
        ..Default::default()
    })
    .await
    .unwrap()
    {
        Some(p) => p,
        None => return,
    };

    // 1. Plain HTTP GET via mixed port
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://{origin_addr}/hello?k=v HTTP/1.1\r\n\
             Host: {origin_addr}\r\n\
             Proxy-Connection: keep-alive\r\n\
             Proxy-Authorization: Basic secret-must-strip\r\n\
             Connection: keep-alive, X-Hop-Only\r\n\
             X-Hop-Only: remove\r\n\
             X-Client-Header: preserved\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(TEST_TIMEOUT, client.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8(resp).unwrap();
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {resp_str}"
        );
        assert!(resp_str.contains("GET /hello?k=v HTTP/1.1\r\n"));
        assert!(resp_str.contains("X-Client-Header: preserved\r\n"));
        assert!(!resp_str.contains("Proxy-Connection"));
        assert!(!resp_str.contains("Proxy-Authorization"));
        assert!(!resp_str.contains("X-Hop-Only"));
    }

    // 2. Plain HTTP POST with body forwarded intact
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let body = "yachiyo-plain-post-payload";
        let req = format!(
            "POST http://{origin_addr}/submit HTTP/1.1\r\n\
             Host: {origin_addr}\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(TEST_TIMEOUT, client.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8(resp).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_str.contains("POST /submit HTTP/1.1\r\n"));
        assert!(resp_str.ends_with(body));
    }

    drop(proxy);
}

#[tokio::test]
async fn test_http_outbound_with_basic_auth_and_plain_http_chaining() {
    let echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();
    let (origin_addr, _origin_task) = spawn_http_echo_origin().await;

    // Base64("alice:s3cr3t") == "YWxpY2U6czNjcjN0"
    let (upstream_ok_addr, ok_hits, _up1) =
        spawn_mock_http_connect_proxy(Some("YWxpY2U6czNjcjN0")).await;
    let (upstream_bad_addr, _bad_hits, _up2) =
        spawn_mock_http_connect_proxy(Some("YWxpY2U6czNjcjN0")).await;

    let proxy_addr = ProxyProcess::get_available_addr();
    let yaml = format!(
        r#"schema_version: 1
listeners:
  mixed: "{proxy_addr}"
outbounds:
  http_ok:
    type: http
    server: "{upstream_ok_addr}"
    username: "alice"
    password: "s3cr3t"
  http_bad_auth:
    type: http
    server: "{upstream_bad_addr}"
    username: "alice"
    password: "wrong-password"
rules:
  - "DST-PORT,{},http_ok"
  - "DST-PORT,{},http_ok"
  - "DOMAIN-KEYWORD,badauth,http_bad_auth"
  - "MATCH,DIRECT"
"#,
        echo.port(),
        origin_addr.port()
    );
    let cfg = TempFile::write("http-outbound", &yaml);

    let proxy = match ProxyProcess::start_or_skip(ProxyConfig {
        mixed_addr: Some(proxy_addr),
        extra_args: vec!["--config".into(), cfg.path.to_string_lossy().into()],
        ..Default::default()
    })
    .await
    .unwrap()
    {
        Some(p) => p,
        None => return,
    };

    // 1. SOCKS5 CONNECT -> HTTP outbound (Basic auth) -> TCP echo
    let target = TargetDestination::from_socket_addr(echo.addr());
    let stream = socks5_connect(proxy_addr, &target, TEST_TIMEOUT)
        .await
        .unwrap();
    verify_bidirectional_echo(stream, b"through-http-outbound-auth")
        .await
        .unwrap();

    // 2. Plain HTTP GET inbound -> HTTP outbound (Basic auth) -> HTTP origin
    let mut http_client = TcpStream::connect(proxy_addr).await.unwrap();
    let req =
        format!("GET http://{origin_addr}/via-http-out HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    http_client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(TEST_TIMEOUT, http_client.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    let resp_str = String::from_utf8(resp).unwrap();
    assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp_str.contains("GET /via-http-out HTTP/1.1\r\n"));
    assert_eq!(ok_hits.load(Ordering::Relaxed), 2);

    // 3. Bad Basic auth credentials return 502 on HTTP CONNECT and never leak password to logs
    let mut bad_client = TcpStream::connect(proxy_addr).await.unwrap();
    bad_client
        .write_all(b"CONNECT badauth.example:443 HTTP/1.1\r\nHost: badauth.example:443\r\n\r\n")
        .await
        .unwrap();
    let (status, _, _) = read_http_response(&mut bad_client).await.unwrap();
    assert_eq!(status, 502);

    proxy
        .assert_zero_payload_logging(&["s3cr3t", "wrong-password"])
        .await;

    drop(proxy);
}

#[tokio::test]
async fn test_extended_rules_and_reject_drop_for_tcp_and_udp() {
    let echo_allowed = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();
    let echo_dropped = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], src).await;
        }
    });

    let proxy_addr = ProxyProcess::get_available_addr();
    let yaml = format!(
        r#"schema_version: 1
listeners:
  mixed: "{proxy_addr}"
rules:
  - "DOMAIN-KEYWORD,silentdrop,REJECT-DROP"
  - "DOMAIN-KEYWORD,hardreject,REJECT"
  - "NETWORK,udp,REJECT-DROP"
  - "DST-PORT,{},REJECT-DROP"
  - "DST-PORT,{}-{},DIRECT"
  - "SRC-IP-CIDR,127.0.0.0/8,DIRECT"
  - "MATCH,REJECT"
"#,
        echo_dropped.port(),
        echo_allowed.port(),
        echo_allowed.port()
    );
    let cfg = TempFile::write("extended-rules", &yaml);

    let proxy = match ProxyProcess::start_or_skip(ProxyConfig {
        mixed_addr: Some(proxy_addr),
        extra_args: vec!["--config".into(), cfg.path.to_string_lossy().into()],
        ..Default::default()
    })
    .await
    .unwrap()
    {
        Some(p) => p,
        None => return,
    };

    // 1. DOMAIN-KEYWORD -> REJECT returns HTTP 403 Forbidden
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(b"CONNECT api.hardreject.example:443 HTTP/1.1\r\nHost: api.hardreject.example:443\r\n\r\n")
            .await
            .unwrap();
        let (status, _, _) = read_http_response(&mut client).await.unwrap();
        assert_eq!(status, 403);
    }

    // 2. DOMAIN-KEYWORD -> REJECT-DROP closes TCP silently with 0 response bytes
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(b"CONNECT api.silentdrop.example:443 HTTP/1.1\r\nHost: api.silentdrop.example:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(TEST_TIMEOUT, client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            n, 0,
            "REJECT-DROP must close silently without HTTP response"
        );
    }

    // 3. DST-PORT -> REJECT-DROP closes SOCKS5 silently without REP reply
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let auth = socks5_handshake_raw(&mut client, &[socks5_constants::METHOD_NO_AUTH])
            .await
            .unwrap();
        assert_eq!(auth, [0x05, 0x00]);
        let req = [
            0x05,
            0x01,
            0x00,
            0x01,
            127,
            0,
            0,
            1,
            (echo_dropped.port() >> 8) as u8,
            (echo_dropped.port() & 0xff) as u8,
        ];
        client.write_all(&req).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(TEST_TIMEOUT, client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "SOCKS5 REJECT-DROP must close silently without REP");
    }

    // 4. DST-PORT range + SRC-IP-CIDR -> DIRECT succeeds
    {
        let stream = http_connect(
            proxy_addr,
            &TargetDestination::from_socket_addr(echo_allowed.addr()),
            TEST_TIMEOUT,
        )
        .await
        .unwrap();
        verify_bidirectional_echo(stream, b"allowed-by-dst-port")
            .await
            .unwrap();
    }

    // 5. NETWORK,udp,REJECT-DROP silently drops UDP datagrams while TCP still works
    {
        let mut ctrl = TcpStream::connect(proxy_addr).await.unwrap();
        let _ = socks5_handshake_raw(&mut ctrl, &[socks5_constants::METHOD_NO_AUTH])
            .await
            .unwrap();
        let reply = socks5_send_raw_request(
            &mut ctrl,
            socks5_constants::VERSION,
            socks5_constants::CMD_UDP_ASSOCIATE,
            0x00,
            socks5_constants::ATYP_IPV4,
            &[0, 0, 0, 0],
            0,
        )
        .await
        .unwrap();
        assert_eq!(reply.rep, socks5_constants::REP_SUCCESS);
        let relay_addr = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            reply.bnd_port,
        );

        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = encode_socks5_udp_packet(&TargetAddr::from(udp_echo_addr), b"drop-udp").unwrap();
        udp_client.send_to(&pkt, relay_addr).await.unwrap();

        let mut recv = [0u8; 512];
        let res =
            tokio::time::timeout(Duration::from_millis(250), udp_client.recv_from(&mut recv)).await;
        assert!(
            res.is_err(),
            "NETWORK,udp,REJECT-DROP must drop UDP datagrams (unexpected packet: {:?})",
            res.ok()
                .and_then(|r| r.ok())
                .and_then(|(n, _)| decode_socks5_udp_packet(&recv[..n]).ok())
        );
    }

    drop(proxy);
}
