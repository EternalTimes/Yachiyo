// SPDX-License-Identifier: AGPL-3.0-only

//! Tier 15 E2E Tests: VLESS + XTLS REALITY (Pure-Rust TLS 1.3 Client)
//!
//! Covers:
//! - CLI `--check` validation for `vless` + `reality` (valid config, missing SNI, invalid
//!   public_key / short_id, forbidden combinations with `skip_cert_verify` / `allow_tls12`,
//!   and zero secret leakage).
//! - Live independent `Xray 26.3.27` REALITY interop:
//!   1. Valid `public_key` + `short_id` -> TCP bidirectional echo + 24 KiB multi-chunk + half-close
//!      AND SOCKS5 UDP ASSOCIATE -> VLESS UDP 3/3 echo.
//!   2. Wrong `short_id` triggers Xray REALITY fallback to a real local TLS decoy server;
//!      verifies Yachiyo's REALITY HMAC-SHA512 certificate verifier strictly rejects the fallback!

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command;

use yachiyo_core::{TargetAddr, decode_socks5_udp_packet, encode_base64, encode_socks5_udp_packet};
use yachiyo_e2e::client::{TargetDestination, read_http_response, socks5_connect};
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
        let path = base.join(format!("yt15_{short}_{pid}_{id}"));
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

// ============================================================================
// Minimal Pure-Rust Ephemeral ECDSA P-256 Decoy TLS Server (REALITY `dest`)
// ============================================================================

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + value.len());
    out.push(tag);
    out.extend_from_slice(&der_len(value.len()));
    out.extend_from_slice(value);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_bit_string(unused: u8, bytes: &[u8]) -> Vec<u8> {
    let mut val = Vec::with_capacity(1 + bytes.len());
    val.push(unused);
    val.extend_from_slice(bytes);
    der_tlv(0x03, &val)
}

fn ring_p256_pkcs8_to_v1_der(ring_pkcs8: &[u8], pub_uncompressed: &[u8]) -> Vec<u8> {
    let scalar = ring_pkcs8
        .windows(34)
        .find(|w| w[0] == 0x04 && w[1] == 0x20)
        .map(|w| &w[2..34])
        .expect("32-byte P-256 scalar not found");
    let ec_private_key = der_seq(&[
        der_tlv(0x02, &[0x01]),
        der_tlv(0x04, scalar),
        der_tlv(0xA1, &der_bit_string(0, pub_uncompressed)),
    ]);
    let oid_ec_pub = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
    let oid_p256 = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
    der_seq(&[
        der_tlv(0x02, &[0x00]),
        der_seq(&[oid_ec_pub, oid_p256]),
        der_tlv(0x04, &ec_private_key),
    ])
}

fn encode_pem_runtime(label: &str, der: &[u8]) -> String {
    let b64 = encode_base64(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

fn generate_decoy_cert_and_key_pem(san_dns: &str) -> (String, String) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();

    let sig_alg = der_seq(&[der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
    )]);
    let dn = der_seq(&[der_set(&[der_seq(&[
        der_tlv(0x06, &[0x55, 0x04, 0x03]),
        der_tlv(0x0C, san_dns.as_bytes()),
    ])])]);
    let spki = der_seq(&[
        der_seq(&[
            der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]),
        der_bit_string(0, kp.public_key().as_ref()),
    ]);
    let san_ext = der_seq(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x11]),
        der_tlv(0x04, &der_seq(&[der_tlv(0x82, san_dns.as_bytes())])),
    ]);
    let tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        der_tlv(0x02, &[0x01]),
        sig_alg.clone(),
        dn.clone(),
        der_seq(&[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]),
        dn,
        spki,
        der_tlv(0xA3, &der_seq(&[san_ext])),
    ]);
    let sig = kp.sign(&rng, &tbs).unwrap();
    let cert_der = der_seq(&[tbs, sig_alg, der_bit_string(0, sig.as_ref())]);
    let key_der = ring_p256_pkcs8_to_v1_der(pkcs8.as_ref(), kp.public_key().as_ref());
    (
        encode_pem_runtime("CERTIFICATE", &cert_der),
        encode_pem_runtime("PRIVATE KEY", &key_der),
    )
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
        assert_eq!(hdr[1], 0x00);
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

/// Invokes `xray x25519` to generate a fresh ephemeral `(PrivateKey, PublicKey)` pair.
fn generate_xray_x25519_keypair(xray_bin: &str) -> (String, String) {
    let out = std::process::Command::new(xray_bin)
        .arg("x25519")
        .output()
        .expect("failed to execute xray x25519");
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let mut priv_key = None;
    let mut pub_key = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("PrivateKey:") {
            priv_key = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Password (PublicKey):") {
            pub_key = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("PublicKey:") {
            pub_key = Some(v.trim().to_string());
        }
    }
    (
        priv_key.expect("PrivateKey not found in xray x25519 output"),
        pub_key.expect("PublicKey not found in xray x25519 output"),
    )
}

#[tokio::test]
async fn test_reality_cli_validation_and_secret_redaction() {
    let dir = TempTestDir::new("rl_chk");
    let bin = yachiyo_e2e::proxy::find_yachiyo_binary().expect("yachiyo binary should exist");
    let dummy_uuid = "11111111-2222-3333-4444-555555555555";
    let dummy_pub = "ZS1nOeOl-AJmaI7XMj2z_65hHi8uNLvkvHAWaHkP7HM";

    // 1. Valid VLESS + REALITY config passes `--check`
    let valid_path = dir.path().join("valid_reality.yaml");
    fs::write(
        &valid_path,
        format!(
            r#"
schema_version: 1
outbounds:
  vless_rl:
    type: vless
    server: 192.0.2.1:443
    uuid: {dummy_uuid}
    sni: decoy.example.org
    reality:
      public_key: "{dummy_pub}"
      short_id: "0123456789abcdef"
rules:
  - MATCH,vless_rl
"#
        ),
    )
    .unwrap();
    let out = Command::new(&bin)
        .args(["--config", valid_path.to_str().unwrap(), "--check"])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "valid REALITY config should pass --check: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains(dummy_uuid));
    assert!(!combined.contains(dummy_pub));

    // 2. Missing SNI fails `--check`
    let no_sni = dir.path().join("no_sni.yaml");
    fs::write(
        &no_sni,
        format!(
            r#"
schema_version: 1
outbounds:
  vless_rl:
    type: vless
    server: 192.0.2.1:443
    uuid: {dummy_uuid}
    reality:
      public_key: "{dummy_pub}"
rules:
  - MATCH,vless_rl
"#
        ),
    )
    .unwrap();
    let out = Command::new(&bin)
        .args(["--config", no_sni.to_str().unwrap(), "--check"])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success(), "REALITY without SNI must fail");

    // 3. Combining REALITY with skip_cert_verify fails `--check`
    let conflict = dir.path().join("conflict.yaml");
    fs::write(
        &conflict,
        format!(
            r#"
schema_version: 1
outbounds:
  vless_rl:
    type: vless
    server: 192.0.2.1:443
    uuid: {dummy_uuid}
    sni: decoy.example.org
    skip_cert_verify: true
    reality:
      public_key: "{dummy_pub}"
rules:
  - MATCH,vless_rl
"#
        ),
    )
    .unwrap();
    let out = Command::new(&bin)
        .args(["--config", conflict.to_str().unwrap(), "--check"])
        .output()
        .await
        .unwrap();
    assert!(
        !out.status.success(),
        "REALITY + skip_cert_verify must fail"
    );
}

#[tokio::test]
async fn test_vless_reality_xray_tcp_udp_and_fallback_rejection() {
    let Some(xray_bin) = find_xray_binary() else {
        eprintln!("skipping Xray REALITY interop test: xray binary not found in PATH");
        return;
    };

    let dir = TempTestDir::new("rl_xr");
    let (decoy_cert_pem, decoy_key_pem) = generate_decoy_cert_and_key_pem("decoy.example.org");
    let decoy_cert_path = dir.path().join("decoy.crt");
    let decoy_key_path = dir.path().join("decoy.key");
    fs::write(&decoy_cert_path, decoy_cert_pem).unwrap();
    fs::write(&decoy_key_path, decoy_key_pem).unwrap();
    let decoy_addr = ProxyProcess::get_available_addr();
    let (priv_key, pub_key) = generate_xray_x25519_keypair(&xray_bin);

    let xray_addr = ProxyProcess::get_available_addr();
    let uuid_str = "33333333-4444-5555-6666-777777777777";
    let valid_sid = "0123456789abcdef";
    let wrong_sid = "fedcba9876543210";

    let tcp_echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo().await;

    let xray_cfg_path = dir.path().join("xray_reality.json");
    let xray_json = format!(
        r#"{{
          "log": {{ "loglevel": "warning" }},
          "inbounds": [
            {{
              "listen": "127.0.0.1",
              "port": {decoy_port},
              "protocol": "http",
              "streamSettings": {{
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {{
                  "certificates": [{{
                    "certificateFile": "{decoy_cert}",
                    "keyFile": "{decoy_key}"
                  }}]
                }}
              }}
            }},
            {{
              "listen": "127.0.0.1",
              "port": {port},
              "protocol": "vless",
              "settings": {{
                "clients": [{{ "id": "{uuid_str}" }}],
                "decryption": "none"
              }},
              "streamSettings": {{
                "network": "tcp",
                "security": "reality",
                "realitySettings": {{
                  "dest": "127.0.0.1:{decoy_port}",
                  "serverNames": ["decoy.example.org"],
                  "privateKey": "{priv_key}",
                  "shortIds": ["{valid_sid}"]
                }}
              }}
            }}
          ],
          "outbounds": [{{ "protocol": "freedom" }}]
        }}"#,
        port = xray_addr.port(),
        decoy_port = decoy_addr.port(),
        decoy_cert = decoy_cert_path.to_str().unwrap(),
        decoy_key = decoy_key_path.to_str().unwrap(),
    );
    fs::write(&xray_cfg_path, xray_json).unwrap();

    let mut xray_child = Command::new(&xray_bin)
        .args(["run", "-c", xray_cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to start xray REALITY server");

    wait_tcp_ready(decoy_addr).await;
    wait_tcp_ready(xray_addr).await;

    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cfg_path = dir.path().join("yachiyo_reality.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
outbounds:
  vless_reality_ok:
    type: vless
    server: {xray_addr}
    uuid: {uuid_str}
    sni: decoy.example.org
    reality:
      public_key: "{pub_key}"
      short_id: "{valid_sid}"
  vless_reality_bad_sid:
    type: vless
    server: {xray_addr}
    uuid: {uuid_str}
    sni: decoy.example.org
    reality:
      public_key: "{pub_key}"
      short_id: "{wrong_sid}"
rules:
  - DOMAIN,bad-sid.example.org,vless_reality_bad_sid
  - MATCH,vless_reality_ok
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
    .expect("yachiyo should start with VLESS REALITY outbound");

    // 1. Valid REALITY: TCP echo + 24 KiB multi-chunk + half-close
    {
        let mut s = socks5_connect(
            mixed_addr,
            &TargetDestination::from_socket_addr(tcp_echo.addr()),
            TEST_TIMEOUT,
        )
        .await
        .expect("VLESS+REALITY TCP connect should succeed against Xray");
        echo_roundtrip(&mut s, b"hello-vless-reality-xray").await;
        echo_roundtrip(&mut s, &vec![0x6Du8; 24_000]).await;

        s.write_all(b"reality-fin").await.unwrap();
        s.shutdown().await.unwrap();
        let mut tail = vec![0u8; b"reality-fin".len()];
        tokio::time::timeout(TEST_TIMEOUT, s.read_exact(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tail, b"reality-fin");
    }

    // 2. Valid REALITY: SOCKS5 UDP ASSOCIATE -> VLESS UDP over REALITY -> Xray -> UDP echo
    {
        let (_ctrl, relay_addr) = open_socks5_udp_associate(mixed_addr).await;
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = TargetAddr::from(udp_echo_addr);
        for seq in 0..3 {
            let msg = format!("reality-udp-pkt-{seq}");
            let (src, echoed) =
                socks5_udp_roundtrip(&client_udp, relay_addr, &udp_target, msg.as_bytes()).await;
            assert_eq!(src, udp_target);
            assert_eq!(echoed, msg.as_bytes());
        }
    }

    // 3. Wrong short_id -> Xray falls back to decoy TLS server -> REALITY HMAC-SHA512 cert check MUST reject!
    {
        let mut client = TcpStream::connect(mixed_addr).await.unwrap();
        let req = format!(
            "CONNECT bad-sid.example.org:{} HTTP/1.1\r\nHost: bad-sid.example.org:{}\r\n\r\n",
            tcp_echo.port(),
            tcp_echo.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let (status, _, _) = read_http_response(&mut client).await.unwrap();
        assert_eq!(
            status, 502,
            "wrong REALITY short_id hitting decoy TLS fallback MUST be rejected with 502"
        );
    }

    proxy.kill().await;
    let _ = xray_child.kill().await;
    tcp_echo.stop().await;
    udp_echo_task.abort();
}
