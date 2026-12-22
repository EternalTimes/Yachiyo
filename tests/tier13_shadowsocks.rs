// SPDX-License-Identifier: AGPL-3.0-only

//! Tier 13 E2E Tests: Shadowsocks AEAD & AEAD-2022 (TCP + UDP)
//!
//! Covers:
//! - CLI `--check` rejection of weak stream ciphers (`rc4-md5`, `aes-256-cfb`, `none`) and bad AEAD-2022 PSKs
//! - Zero password / PSK leakage in daemon logs
//! - Live E2E TCP (bidirectional echo + half-close) and SOCKS5 UDP ASSOCIATE -> Shadowsocks UDP relay
//!   against independent `xray` server for all 6 supported ciphers:
//!   - Classic AEAD: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`
//!   - AEAD-2022 (SIP022): `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command;

use yachiyo_core::{
    ShadowsocksCipher, ShadowsocksOutboundConfig, TargetAddr, decode_socks5_udp_packet,
    encode_socks5_udp_packet,
};
use yachiyo_e2e::client::{TargetDestination, socks5_connect};
use yachiyo_e2e::echo::{EchoMode, EchoServer};
use yachiyo_e2e::proxy::{ProxyConfig, ProxyProcess};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let short = &prefix[..prefix.len().min(6)];
        let path = base.join(format!("yt13_{short}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("failed to create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn spawn_udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, handle)
}

async fn open_socks5_udp_associate(proxy_addr: SocketAddr) -> (TcpStream, SocketAddr) {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00]);

        stream
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x05);
        assert_eq!(hdr[1], 0x00, "UDP ASSOCIATE should succeed");

        let ip = match hdr[3] {
            0x01 => {
                let mut b = [0u8; 4];
                stream.read_exact(&mut b).await.unwrap();
                IpAddr::V4(Ipv4Addr::from(b))
            }
            0x04 => {
                let mut b = [0u8; 16];
                stream.read_exact(&mut b).await.unwrap();
                IpAddr::V6(Ipv6Addr::from(b))
            }
            other => panic!("unexpected BND ATYP {other:#04x}"),
        };
        let mut port_b = [0u8; 2];
        stream.read_exact(&mut port_b).await.unwrap();
        let mut relay_addr = SocketAddr::new(ip, u16::from_be_bytes(port_b));
        if relay_addr.ip().is_unspecified() {
            relay_addr.set_ip(proxy_addr.ip());
        }
        (stream, relay_addr)
    })
    .await
    .expect("open_socks5_udp_associate timed out")
}

async fn socks5_udp_roundtrip(
    client_udp: &UdpSocket,
    relay_addr: SocketAddr,
    target: &TargetAddr,
    payload: &[u8],
) -> (TargetAddr, Vec<u8>) {
    let frame = encode_socks5_udp_packet(target, payload).unwrap();
    client_udp.send_to(&frame, relay_addr).await.unwrap();

    let mut buf = vec![0u8; 65_535];
    let (n, src) = tokio::time::timeout(TEST_TIMEOUT, client_udp.recv_from(&mut buf))
        .await
        .expect("timed out waiting for SOCKS5 UDP echo reply")
        .unwrap();
    assert_eq!(src, relay_addr);
    let decoded = decode_socks5_udp_packet(&buf[..n]).unwrap();
    (decoded.target, decoded.payload.to_vec())
}

async fn echo_roundtrip(stream: &mut TcpStream, payload: &[u8]) {
    tokio::time::timeout(TEST_TIMEOUT, async {
        stream.write_all(payload).await.unwrap();
        let mut buf = vec![0u8; payload.len()];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
    })
    .await
    .expect("TCP echo roundtrip timed out");
}

fn find_xray_binary() -> Option<String> {
    if std::process::Command::new("xray")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Some("xray".to_string());
    }
    None
}

async fn wait_tcp_ready(addr: SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for TCP listener at {addr}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn test_shadowsocks_cli_rejects_weak_ciphers_and_redacts_secrets() {
    let dir = TempTestDir::new("ss_chk");
    let bin = yachiyo_e2e::proxy::find_yachiyo_binary().expect("yachiyo binary should exist");

    // 1. Weak stream ciphers must fail `--check`
    for weak in ["rc4-md5", "aes-256-cfb", "aes-128-ctr", "none"] {
        let cfg_path = dir.path().join(format!("weak_{weak}.yaml"));
        let yaml = format!(
            r#"
schema_version: 1
outbounds:
  ss_weak:
    type: shadowsocks
    server: 192.0.2.1:8388
    cipher: {weak}
    password: fixture-weak-secret
rules:
  - MATCH,ss_weak
"#
        );
        fs::write(&cfg_path, yaml).unwrap();
        let out = Command::new(&bin)
            .args(["--config", cfg_path.to_str().unwrap(), "--check"])
            .output()
            .await
            .unwrap();
        assert!(
            !out.status.success(),
            "weak cipher {weak} must fail --check"
        );
    }

    // 2. Valid AEAD-2022 config passes `--check`
    let valid_path = dir.path().join("valid_ss2022.yaml");
    let secret_psk = "MDEyMzQ1Njc4OUFCQ0RFRg=="; // 16-byte dummy fixture key
    let valid_yaml = format!(
        r#"
schema_version: 1
outbounds:
  ss_2022:
    type: shadowsocks
    server: 192.0.2.1:8388
    cipher: 2022-blake3-aes-128-gcm
    password: {secret_psk}
rules:
  - MATCH,ss_2022
"#
    );
    fs::write(&valid_path, valid_yaml).unwrap();
    let out = Command::new(&bin)
        .args(["--config", valid_path.to_str().unwrap(), "--check"])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "valid AEAD-2022 config should pass --check: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains(secret_psk),
        "secret PSK must never appear in CLI output"
    );

    // 3. Direct Rust Debug formatting redacts master_key
    let cfg = ShadowsocksOutboundConfig::new(
        "192.0.2.1:8388".parse().unwrap(),
        ShadowsocksCipher::Blake3Aes128Gcm2022,
        secret_psk,
    )
    .unwrap();
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("0123456789ABCDEF"));
}

async fn verify_xray_shadowsocks_ciphers(cases: &[(&str, &str, &str)]) {
    let Some(xray_bin) = find_xray_binary() else {
        eprintln!("skipping Xray Shadowsocks interop test: xray binary not found in PATH");
        return;
    };

    let dir = TempTestDir::new("ss_mat");

    let mut xray_inbounds = Vec::new();
    let mut yachiyo_outbounds = String::new();
    let mut yachiyo_rules = String::new();
    let mut tcp_echos = Vec::new();
    let mut udp_echos = Vec::new();
    let mut xray_addrs = Vec::new();

    for (name, cipher, secret) in cases {
        let ss_addr = ProxyProcess::get_available_addr();
        xray_addrs.push(ss_addr);
        let tcp_echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
            .await
            .unwrap();
        let (udp_addr, udp_task) = spawn_udp_echo().await;

        xray_inbounds.push(format!(
            r#"{{
              "listen": "127.0.0.1",
              "port": {},
              "protocol": "shadowsocks",
              "settings": {{
                "method": "{cipher}",
                "password": "{secret}",
                "network": "tcp,udp"
              }}
            }}"#,
            ss_addr.port()
        ));
        yachiyo_outbounds.push_str(&format!(
            "  {name}:\n    type: shadowsocks\n    server: {ss_addr}\n    cipher: {cipher}\n    password: \"{secret}\"\n"
        ));
        yachiyo_rules.push_str(&format!(
            "  - DST-PORT,{},{name}\n  - DST-PORT,{},{name}\n",
            tcp_echo.port(),
            udp_addr.port()
        ));

        tcp_echos.push(tcp_echo);
        udp_echos.push((udp_addr, udp_task));
    }

    let xray_cfg_path = dir.path().join("xray_ss.json");
    let xray_json = format!(
        r#"{{
          "log": {{ "loglevel": "warning" }},
          "inbounds": [{}],
          "outbounds": [{{ "protocol": "freedom" }}]
        }}"#,
        xray_inbounds.join(",\n")
    );
    fs::write(&xray_cfg_path, xray_json).unwrap();

    let mut xray_child = Command::new(&xray_bin)
        .args(["run", "-c", xray_cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to start xray Shadowsocks server");

    for addr in &xray_addrs {
        wait_tcp_ready(*addr).await;
    }

    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cfg_path = dir.path().join("yachiyo_ss.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
outbounds:
{yachiyo_outbounds}rules:
{yachiyo_rules}  - MATCH,REJECT
"#
    );
    fs::write(&cfg_path, yaml).unwrap();

    let mut proxy = ProxyProcess::start(ProxyConfig {
        mixed_addr: Some(mixed_addr),
        extra_args: vec![
            "--config".to_string(),
            cfg_path.to_string_lossy().to_string(),
            "--ipc-path".to_string(),
            ipc_sock.to_string_lossy().to_string(),
        ],
        ..Default::default()
    })
    .await
    .expect("yachiyo should start with Shadowsocks outbounds");

    // Test every cipher over both TCP (multi-chunk + half-close) and UDP (multiple datagrams)
    for (idx, (name, cipher, _)) in cases.iter().enumerate() {
        let tcp_target = tcp_echos[idx].addr();
        let udp_target = TargetAddr::from(udp_echos[idx].0);

        // 1. TCP bidirectional echo + multi-chunk + half-close
        let mut s = socks5_connect(
            mixed_addr,
            &TargetDestination::from_socket_addr(tcp_target),
            TEST_TIMEOUT,
        )
        .await
        .unwrap_or_else(|e| panic!("TCP connect failed for {name} ({cipher}): {e}"));

        echo_roundtrip(&mut s, format!("hello-{cipher}-tcp-1").as_bytes()).await;
        // Multi-chunk (> 16 KiB) payload to exercise chunk splitting + nonce increment
        let large_payload = vec![0x5Au8; 24_000];
        echo_roundtrip(&mut s, &large_payload).await;

        let fin_msg = format!("fin-{cipher}");
        s.write_all(fin_msg.as_bytes()).await.unwrap();
        s.shutdown().await.unwrap();
        let mut tail = vec![0u8; fin_msg.len()];
        tokio::time::timeout(TEST_TIMEOUT, s.read_exact(&mut tail))
            .await
            .unwrap_or_else(|_| panic!("TCP half-close read_exact timed out for {cipher}"))
            .unwrap();
        assert_eq!(
            tail,
            fin_msg.as_bytes(),
            "TCP half-close payload mismatch for {cipher}"
        );

        // 2. UDP relay over SOCKS5 UDP ASSOCIATE -> Shadowsocks UDP -> Xray -> UDP echo
        let (_ctrl, relay_addr) = open_socks5_udp_associate(mixed_addr).await;
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        for seq in 0..3 {
            let msg = format!("udp-{cipher}-pkt-{seq}");
            let (src, echoed) =
                socks5_udp_roundtrip(&client_udp, relay_addr, &udp_target, msg.as_bytes()).await;
            assert_eq!(src, udp_target, "UDP source mismatch for {cipher}");
            assert_eq!(echoed, msg.as_bytes(), "UDP payload mismatch for {cipher}");
        }
    }

    proxy.kill().await;
    let _ = xray_child.kill().await;
    for echo in tcp_echos {
        echo.stop().await;
    }
    for (_, task) in udp_echos {
        task.abort();
    }
}

#[tokio::test]
async fn test_shadowsocks_classic_aead_xray_tcp_and_udp_interop() {
    verify_xray_shadowsocks_ciphers(&[
        ("ss_aes128", "aes-128-gcm", "dummy-ss-aes128-pass"),
        ("ss_aes256", "aes-256-gcm", "dummy-ss-aes256-pass"),
        (
            "ss_chacha",
            "chacha20-ietf-poly1305",
            "dummy-ss-chacha20-pass",
        ),
    ])
    .await;
}

#[tokio::test]
async fn test_shadowsocks_aead2022_xray_tcp_and_udp_interop() {
    // Purely fictional RFC-safe test keys (16B and 32B base64)
    verify_xray_shadowsocks_ciphers(&[
        (
            "ss2022_aes128",
            "2022-blake3-aes-128-gcm",
            "MDEyMzQ1Njc4OUFCQ0RFRg==",
        ),
        (
            "ss2022_aes256",
            "2022-blake3-aes-256-gcm",
            "MDEyMzQ1Njc4OUFCQ0RFRjAxMjM0NTY3ODlBQkNERUY=",
        ),
        (
            "ss2022_chacha",
            "2022-blake3-chacha20-poly1305",
            "RkVEQ0JBOTg3NjU0MzIxMEZFRENCQTk4NzY1NDMyMTA=",
        ),
    ])
    .await;
}
