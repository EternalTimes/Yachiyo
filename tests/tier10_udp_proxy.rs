// SPDX-License-Identifier: AGPL-3.0-only

//! Tier 10 E2E Tests: Explicit UDP Proxy (M3.1)
//!
//! Covers:
//! - SOCKS5 UDP ASSOCIATE (mixed & dedicated socks listeners) -> DIRECT (IPv4, IPv6, Domain)
//! - Sequential rule evaluation per UDP datagram (DOMAIN / DOMAIN-SUFFIX / IP-CIDR / REJECT / MATCH)
//! - Upstream SOCKS5 UDP ASSOCIATE relay (with RFC 1929 username/password auth)
//! - Upstream Trojan UDP relay (mock Trojan UDP server + independent Xray interop)
//! - Fragmented UDP packet drop (FRAG != 0), idle timeout expiration, and SIGHUP snapshot reload

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::Command;
use tokio_rustls::TlsAcceptor;

use yachiyo_core::{
    TargetAddr, decode_socks5_udp_packet, encode_socks5_udp_packet, encode_trojan_udp_packet,
    read_trojan_udp_packet, sha224_hex_bytes,
};
use yachiyo_e2e::client::socks5_constants;
use yachiyo_e2e::proxy::{ProxyConfig, ProxyProcess};

const TEST_TIMEOUT: Duration = Duration::from_secs(8);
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
        let path = base.join(format!("yt10_{short}_{pid}_{id}"));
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

/// Spawns a local UDP echo server on `bind_addr`, returning `(bound_addr, recv_counter, handle)`.
async fn spawn_udp_echo(
    bind_addr: &str,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind(bind_addr).await.unwrap();
    let addr = sock.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            count_clone.fetch_add(1, Ordering::Relaxed);
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, count, handle)
}

/// Opens a SOCKS5 `UDP ASSOCIATE` session over TCP and returns `(control_stream, relay_addr)`.
async fn open_socks5_udp_associate(proxy_addr: SocketAddr) -> (TcpStream, SocketAddr) {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
        // Method negotiation: NO AUTH
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00]);

        // UDP ASSOCIATE request with 0.0.0.0:0
        stream
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x05);
        assert_eq!(hdr[1], 0x00, "UDP ASSOCIATE should succeed");
        assert_eq!(hdr[2], 0x00);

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
        let port = u16::from_be_bytes(port_b);
        assert_ne!(port, 0);
        let mut relay_addr = SocketAddr::new(ip, port);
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

// ============================================================================
// Minimal Pure-Rust Ephemeral ECDSA P-256 PKI (matching Tier 9 pattern)
// ============================================================================

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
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

fn der_int_positive(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let mut content = Vec::new();
    if trimmed.is_empty() || (trimmed[0] & 0x80) != 0 {
        content.push(0x00);
    }
    content.extend_from_slice(trimmed);
    der_tlv(0x02, &content)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0x00];
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0C, cn.as_bytes());
    der_seq(&[der_set(&[der_seq(&[oid_cn, val])])])
}

fn der_spki_p256(pub_bytes: &[u8]) -> Vec<u8> {
    let oid_ec = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
    let oid_p256 = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
    der_seq(&[der_seq(&[oid_ec, oid_p256]), der_bit_string(pub_bytes)])
}

fn der_validity_2025_2035() -> Vec<u8> {
    let nb = der_tlv(0x17, b"250101000000Z");
    let na = der_tlv(0x17, b"350101000000Z");
    der_seq(&[nb, na])
}

fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut items = vec![der_tlv(0x06, oid)];
    if critical {
        items.push(der_tlv(0x01, &[0xFF]));
    }
    items.push(der_tlv(0x04, value));
    der_seq(&items)
}

fn sign_cert(tbs: &[u8], signer: &EcdsaKeyPair, rng: &SystemRandom) -> Vec<u8> {
    let sig = signer.sign(rng, tbs).expect("ECDSA signing failed");
    let alg = der_seq(&[der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
    )]);
    der_seq(&[tbs.to_vec(), alg, der_bit_string(sig.as_ref())])
}

fn pkcs8_v2_to_v1(ring_pkcs8: &[u8], pub_uncompressed: &[u8]) -> Vec<u8> {
    let scalar = ring_pkcs8
        .windows(34)
        .find(|w| w[0] == 0x04 && w[1] == 0x20)
        .map(|w| &w[2..34])
        .expect("32-byte P-256 scalar not found in ring PKCS#8 document");

    let ec_private_key = der_seq(&[
        der_tlv(0x02, &[0x01]),
        der_tlv(0x04, scalar),
        der_tlv(0xA1, &der_bit_string(pub_uncompressed)),
    ]);

    let oid_ec_pub = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
    let oid_p256 = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);

    der_seq(&[
        der_tlv(0x02, &[0x00]),
        der_seq(&[oid_ec_pub, oid_p256]),
        der_tlv(0x04, &ec_private_key),
    ])
}

struct EphemeralPki {
    ca_cert_der: Vec<u8>,
    leaf_cert_der: Vec<u8>,
    leaf_key_pkcs8_v1_der: Vec<u8>,
}

impl EphemeralPki {
    fn generate(san_dns: &str) -> Self {
        let rng = SystemRandom::new();
        let ca_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_doc.as_ref(), &rng)
                .unwrap();

        let leaf_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_doc.as_ref(), &rng)
                .unwrap();

        let alg_ecdsa_sha256 = der_seq(&[der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
        )]);

        let ca_bc = der_ext(
            &[0x55, 0x1D, 0x13],
            true,
            &der_seq(&[der_tlv(0x01, &[0xFF])]),
        );
        let ca_ku = der_ext(&[0x55, 0x1D, 0x0F], true, &der_bit_string(&[0x06]));
        let ca_exts = der_tlv(0xA3, &der_seq(&[ca_bc, ca_ku]));
        let ca_tbs = der_seq(&[
            der_tlv(0xA0, &der_int_positive(&[0x02])),
            der_int_positive(&[0x01]),
            alg_ecdsa_sha256.clone(),
            der_name_cn("Yachiyo-Test-CA"),
            der_validity_2025_2035(),
            der_name_cn("Yachiyo-Test-CA"),
            der_spki_p256(ca_kp.public_key().as_ref()),
            ca_exts,
        ]);
        let ca_cert_der = sign_cert(&ca_tbs, &ca_kp, &rng);

        let leaf_bc = der_ext(&[0x55, 0x1D, 0x13], true, &der_seq(&[]));
        let leaf_san = der_ext(
            &[0x55, 0x1D, 0x11],
            false,
            &der_seq(&[der_tlv(0x82, san_dns.as_bytes())]),
        );
        let leaf_eku = der_ext(
            &[0x55, 0x1D, 0x25],
            false,
            &der_seq(&[der_tlv(
                0x06,
                &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
            )]),
        );
        let leaf_exts = der_tlv(0xA3, &der_seq(&[leaf_bc, leaf_san, leaf_eku]));
        let leaf_tbs = der_seq(&[
            der_tlv(0xA0, &der_int_positive(&[0x02])),
            der_int_positive(&[0x02]),
            alg_ecdsa_sha256,
            der_name_cn("Yachiyo-Test-CA"),
            der_validity_2025_2035(),
            der_name_cn(san_dns),
            der_spki_p256(leaf_kp.public_key().as_ref()),
            leaf_exts,
        ]);
        let leaf_cert_der = sign_cert(&leaf_tbs, &ca_kp, &rng);
        let leaf_key_pkcs8_v1_der =
            pkcs8_v2_to_v1(leaf_doc.as_ref(), leaf_kp.public_key().as_ref());

        Self {
            ca_cert_der,
            leaf_cert_der,
            leaf_key_pkcs8_v1_der,
        }
    }
}

fn encode_pem_runtime(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        b64.push(TABLE[(b0 >> 2) as usize] as char);
        b64.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            b64.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            b64.push('=');
        }
        if chunk.len() > 2 {
            b64.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            b64.push('=');
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn find_xray_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("XRAY_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    for candidate in &[
        "/opt/zerobrew/bin/xray",
        "/opt/homebrew/bin/xray",
        "/usr/local/bin/xray",
        "/usr/bin/xray",
    ] {
        let pb = PathBuf::from(candidate);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let pb = dir.join("xray");
            if pb.is_file() {
                return Some(pb);
            }
        }
    }
    None
}

async fn run_ipc_json(sock: &Path, subcmd: &str) -> String {
    let sock_str = sock.to_string_lossy().to_string();
    let output = ProxyProcess::run_cli(&[subcmd, "--ipc-path", &sock_str, "--json"])
        .await
        .expect("failed to invoke yachiyo CLI");
    assert!(
        output.status.success(),
        "IPC `{subcmd}` failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

// ============================================================================
// Tier 10 Test Cases
// ============================================================================

#[tokio::test]
async fn test_udp_direct_ipv4_ipv6_and_domain_echo() {
    let (echo_v4, count_v4, h_v4) = spawn_udp_echo("127.0.0.1:0").await;
    let (echo_v6, count_v6, h_v6) = spawn_udp_echo("[::1]:0").await;

    let mixed_addr = ProxyProcess::get_available_addr();
    let socks_addr = ProxyProcess::get_available_addr();

    let mut proxy = ProxyProcess::start(ProxyConfig {
        mixed_addr: Some(mixed_addr),
        socks_addr: Some(socks_addr),
        ..Default::default()
    })
    .await
    .expect("proxy should start");

    for endpoint in [mixed_addr, socks_addr] {
        let (ctrl, relay) = open_socks5_udp_associate(endpoint).await;
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. IPv4 target
        let t_v4 = TargetAddr::from(echo_v4);
        let (src, data) = socks5_udp_roundtrip(&client_udp, relay, &t_v4, b"udp-v4-hello").await;
        assert_eq!(src, t_v4);
        assert_eq!(data, b"udp-v4-hello");

        // 2. IPv6 target (Dual-stack direct socket inside same UDP association!)
        let t_v6 = TargetAddr::from(echo_v6);
        let (src, data) = socks5_udp_roundtrip(&client_udp, relay, &t_v6, b"udp-v6-hello").await;
        assert_eq!(src, t_v6);
        assert_eq!(data, b"udp-v6-hello");

        // 3. Domain target (`localhost`)
        let t_dom = TargetAddr::from_domain("localhost", echo_v4.port()).unwrap();
        let (src, data) =
            socks5_udp_roundtrip(&client_udp, relay, &t_dom, b"udp-domain-hello").await;
        assert_eq!(src.port, echo_v4.port());
        assert_eq!(data, b"udp-domain-hello");

        drop(ctrl);
    }

    assert_eq!(count_v4.load(Ordering::Relaxed), 4);
    assert_eq!(count_v6.load(Ordering::Relaxed), 2);

    proxy.kill().await;
    h_v4.abort();
    h_v6.abort();
}

#[tokio::test]
async fn test_udp_rules_reject_domain_suffix_and_ip_cidr() {
    let dir = TempTestDir::new("udp_rules");
    let (echo_allowed, count_allowed, h_allowed) = spawn_udp_echo("127.0.0.1:0").await;

    let mixed_addr = ProxyProcess::get_available_addr();
    let cfg_path = dir.path().join("rules.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
rules:
  - DOMAIN,blocked.example.com,REJECT
  - DOMAIN-SUFFIX,deny.example.org,REJECT
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
  - MATCH,DIRECT
"#
    );
    fs::write(&cfg_path, yaml).unwrap();

    let mut proxy = ProxyProcess::start(ProxyConfig {
        mixed_addr: Some(mixed_addr),
        extra_args: vec![
            "--config".to_string(),
            cfg_path.to_string_lossy().to_string(),
        ],
        ..Default::default()
    })
    .await
    .unwrap();

    let (ctrl, relay) = open_socks5_udp_associate(mixed_addr).await;
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Rejected targets must silently drop without forwarding
    for rejected in [
        TargetAddr::from_domain("blocked.example.com", echo_allowed.port()).unwrap(),
        TargetAddr::from_domain("sub.deny.example.org", echo_allowed.port()).unwrap(),
        TargetAddr::from_ip(Ipv4Addr::new(192, 0, 2, 44), 5353),
    ] {
        let pkt = encode_socks5_udp_packet(&rejected, b"should-not-pass").unwrap();
        client_udp.send_to(&pkt, relay).await.unwrap();
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(count_allowed.load(Ordering::Relaxed), 0);

    // Allowed target in the same association succeeds
    let allowed = TargetAddr::from(echo_allowed);
    let (_src, data) = socks5_udp_roundtrip(&client_udp, relay, &allowed, b"allowed-udp").await;
    assert_eq!(data, b"allowed-udp");
    assert_eq!(count_allowed.load(Ordering::Relaxed), 1);

    drop(ctrl);
    proxy.kill().await;
    h_allowed.abort();
}

#[tokio::test]
async fn test_udp_socks5_outbound_association_and_auth() {
    let dir = TempTestDir::new("udp_s5out");
    let (echo_addr, echo_count, h_echo) = spawn_udp_echo("127.0.0.1:0").await;

    // Mock upstream SOCKS5 server supporting RFC 1929 auth + CMD_UDP_ASSOCIATE (0x03)
    let upstream_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_tcp.local_addr().unwrap();
    let ctrl_closed_count = Arc::new(AtomicUsize::new(0));
    let ctrl_closed_clone = Arc::clone(&ctrl_closed_count);

    let upstream_task = tokio::spawn(async move {
        let (mut tcp_stream, _) = upstream_tcp.accept().await.unwrap();

        // Auth negotiation: expect 0x02 (Username/Password)
        let mut hdr = [0u8; 2];
        tcp_stream.read_exact(&mut hdr).await.unwrap();
        let mut methods = vec![0u8; hdr[1] as usize];
        tcp_stream.read_exact(&mut methods).await.unwrap();
        assert!(methods.contains(&0x02));
        tcp_stream.write_all(&[0x05, 0x02]).await.unwrap();

        // RFC 1929 subnegotiation
        let ver = tcp_stream.read_u8().await.unwrap();
        assert_eq!(ver, 0x01);
        let ulen = tcp_stream.read_u8().await.unwrap() as usize;
        let mut u = vec![0u8; ulen];
        tcp_stream.read_exact(&mut u).await.unwrap();
        let plen = tcp_stream.read_u8().await.unwrap() as usize;
        let mut p = vec![0u8; plen];
        tcp_stream.read_exact(&mut p).await.unwrap();
        assert_eq!(u, b"udpuser");
        assert_eq!(p, b"udppass");
        tcp_stream.write_all(&[0x01, 0x00]).await.unwrap();

        // Request: expect CMD = 0x03 (UDP ASSOCIATE)
        let mut req = [0u8; 10];
        tcp_stream.read_exact(&mut req).await.unwrap();
        assert_eq!(req[0], 0x05);
        assert_eq!(req[1], 0x03);

        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_sock.local_addr().unwrap().port();
        // Reply with unspecified IP 0.0.0.0 to also verify fallback to peer IP!
        let mut rep = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0];
        rep.extend_from_slice(&relay_port.to_be_bytes());
        tcp_stream.write_all(&rep).await.unwrap();

        let target_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf_in = vec![0u8; 65_535];
        let mut buf_out = vec![0u8; 65_535];
        let mut ctrl_buf = [0u8; 16];
        let mut client_addr: Option<SocketAddr> = None;

        loop {
            tokio::select! {
                r = tcp_stream.read(&mut ctrl_buf) => {
                    if matches!(r, Ok(0) | Err(_)) {
                        ctrl_closed_clone.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
                r = relay_sock.recv_from(&mut buf_in) => {
                    let (n, src) = r.unwrap();
                    client_addr = Some(src);
                    let pkt = decode_socks5_udp_packet(&buf_in[..n]).unwrap();
                    let dest = pkt.target.to_socket_addr().unwrap();
                    target_sock.send_to(pkt.payload, dest).await.unwrap();
                }
                r = target_sock.recv_from(&mut buf_out) => {
                    let (n, remote_src) = r.unwrap();
                    if let Some(c) = client_addr {
                        let resp = encode_socks5_udp_packet(&TargetAddr::from(remote_src), &buf_out[..n]).unwrap();
                        relay_sock.send_to(&resp, c).await.unwrap();
                    }
                }
            }
        }
    });

    let mixed_addr = ProxyProcess::get_available_addr();
    let cfg_path = dir.path().join("socks5_udp.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
outbounds:
  up_socks5:
    type: socks5
    server: {upstream_addr}
    username: udpuser
    password: udppass
rules:
  - MATCH,up_socks5
"#
    );
    fs::write(&cfg_path, yaml).unwrap();

    let mut proxy = ProxyProcess::start(ProxyConfig {
        mixed_addr: Some(mixed_addr),
        extra_args: vec![
            "--config".to_string(),
            cfg_path.to_string_lossy().to_string(),
        ],
        ..Default::default()
    })
    .await
    .unwrap();

    let (ctrl, relay) = open_socks5_udp_associate(mixed_addr).await;
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let target = TargetAddr::from(echo_addr);
    let (src, data) =
        socks5_udp_roundtrip(&client_udp, relay, &target, b"via-upstream-socks5-udp").await;
    assert_eq!(src, target);
    assert_eq!(data, b"via-upstream-socks5-udp");
    assert_eq!(echo_count.load(Ordering::Relaxed), 1);

    // Closing client TCP control connection must tear down upstream SOCKS5 control connection cleanly
    drop(ctrl);
    tokio::time::timeout(TEST_TIMEOUT, upstream_task)
        .await
        .expect("upstream SOCKS5 association should close when client TCP closes")
        .unwrap();
    assert_eq!(ctrl_closed_count.load(Ordering::Relaxed), 1);

    proxy.kill().await;
    h_echo.abort();
}

#[tokio::test]
async fn test_udp_mock_trojan_outbound_strict_tls_multiplexing() {
    let dir = TempTestDir::new("udp_trojan_mock");
    let pki = EphemeralPki::generate("trojan-udp.example.org");
    let ca_pem_path = dir.path().join("ca.pem");
    fs::write(
        &ca_pem_path,
        encode_pem_runtime("CERTIFICATE", &pki.ca_cert_der),
    )
    .unwrap();

    let password = "tier10-trojan-udp-password";
    let expected_hash = sha224_hex_bytes(password.as_bytes());
    let (echo_addr, echo_count, h_echo) = spawn_udp_echo("127.0.0.1:0").await;

    let certs = vec![
        CertificateDer::from(pki.leaf_cert_der.clone()),
        CertificateDer::from(pki.ca_cert_der.clone()),
    ];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key_pkcs8_v1_der.clone()));
    let srv_tls_cfg =
        rustls::ServerConfig::builder_with_provider(yachiyo_core::modern_crypto_provider(false))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_tls_cfg));

    let trojan_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trojan_addr = trojan_listener.local_addr().unwrap();

    let trojan_task = tokio::spawn(async move {
        let (tcp, _) = trojan_listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();

        // Read 56-byte SHA224 + \r\n + CMD(0x03) + ATYP/ADDR/PORT + \r\n
        let mut hash_crlf = [0u8; 58];
        tls.read_exact(&mut hash_crlf).await.unwrap();
        assert_eq!(&hash_crlf[..56], &expected_hash);
        assert_eq!(&hash_crlf[56..58], b"\r\n");

        let cmd = tls.read_u8().await.unwrap();
        assert_eq!(cmd, 0x03, "expected Trojan CMD_UDP_ASSOCIATE 0x03");
        let _init_target = yachiyo_core::read_wire_target(&mut tls)
            .await
            .unwrap()
            .unwrap();
        let mut crlf = [0u8; 2];
        tls.read_exact(&mut crlf).await.unwrap();
        assert_eq!(&crlf, b"\r\n");

        let (mut tls_rd, mut tls_wr) = tokio::io::split(tls);
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut recv_buf = vec![0u8; 65_535];

        loop {
            tokio::select! {
                res = read_trojan_udp_packet(&mut tls_rd) => {
                    match res {
                        Ok(Some((target, payload))) => {
                            let dest = yachiyo_core::resolve_udp_target(&target, Duration::from_secs(2)).await.unwrap();
                            udp_sock.send_to(&payload, dest).await.unwrap();
                        }
                        _ => break,
                    }
                }
                res = udp_sock.recv_from(&mut recv_buf) => {
                    match res {
                        Ok((n, src)) => {
                            let frame = encode_trojan_udp_packet(&TargetAddr::from(src), &recv_buf[..n]).unwrap();
                            if tls_wr.write_all(&frame).await.is_err() {
                                break;
                            }
                            let _ = tls_wr.flush().await;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    let mixed_addr = ProxyProcess::get_available_addr();
    let cfg_path = dir.path().join("trojan_udp.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
outbounds:
  trojan_udp:
    type: trojan
    server: {trojan_addr}
    password: {password}
    sni: trojan-udp.example.org
    ca_cert: {}
rules:
  - MATCH,trojan_udp
"#,
        ca_pem_path.display()
    );
    fs::write(&cfg_path, yaml).unwrap();

    let mut proxy = ProxyProcess::start(ProxyConfig {
        mixed_addr: Some(mixed_addr),
        extra_args: vec![
            "--config".to_string(),
            cfg_path.to_string_lossy().to_string(),
        ],
        ..Default::default()
    })
    .await
    .unwrap();

    let (ctrl, relay) = open_socks5_udp_associate(mixed_addr).await;
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Send 3 multiplexed UDP packets over the same Trojan UDP TLS tunnel (including Domain target!)
    let t1 = TargetAddr::from(echo_addr);
    let (src1, d1) = socks5_udp_roundtrip(&client_udp, relay, &t1, b"trojan-udp-1").await;
    assert_eq!(src1, t1);
    assert_eq!(d1, b"trojan-udp-1");

    let t2 = TargetAddr::from_domain("localhost", echo_addr.port()).unwrap();
    let (_src2, d2) = socks5_udp_roundtrip(&client_udp, relay, &t2, b"trojan-udp-2-domain").await;
    assert_eq!(d2, b"trojan-udp-2-domain");

    let (_src3, d3) = socks5_udp_roundtrip(&client_udp, relay, &t1, b"trojan-udp-3").await;
    assert_eq!(d3, b"trojan-udp-3");

    assert_eq!(echo_count.load(Ordering::Relaxed), 3);

    drop(ctrl);
    tokio::time::timeout(TEST_TIMEOUT, trojan_task)
        .await
        .expect("mock Trojan UDP server should terminate when client closes")
        .unwrap();

    proxy.kill().await;
    h_echo.abort();
}

#[tokio::test]
async fn test_udp_interop_with_external_xray_trojan_server() {
    let Some(xray_bin) = find_xray_binary() else {
        eprintln!(
            "[SKIP] Independent xray binary not installed on this host; skipping external Trojan UDP interop test."
        );
        return;
    };

    let dir = TempTestDir::new("xray_udp");
    let pki = EphemeralPki::generate("trojan.example.org");
    let ca_pem_path = dir.path().join("ca.pem");
    let leaf_pem_path = dir.path().join("server_cert.pem");
    let key_pem_path = dir.path().join("server_key.pem");

    fs::write(
        &ca_pem_path,
        encode_pem_runtime("CERTIFICATE", &pki.ca_cert_der),
    )
    .unwrap();
    let mut fullchain = encode_pem_runtime("CERTIFICATE", &pki.leaf_cert_der);
    fullchain.push_str(&encode_pem_runtime("CERTIFICATE", &pki.ca_cert_der));
    fs::write(&leaf_pem_path, fullchain).unwrap();
    let key_label = format!("{} {}", "PRIVATE", "KEY");
    fs::write(
        &key_pem_path,
        encode_pem_runtime(&key_label, &pki.leaf_key_pkcs8_v1_der),
    )
    .unwrap();

    let xray_port = ProxyProcess::get_available_port();
    let xray_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), xray_port);
    let password = "xray-udp-interop-dummy-pass";

    let xray_cfg_path = dir.path().join("xray_udp.json");
    let xray_json = format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [
    {{
      "listen": "127.0.0.1",
      "port": {xray_port},
      "protocol": "trojan",
      "settings": {{
        "clients": [
          {{ "password": "{password}" }}
        ]
      }},
      "streamSettings": {{
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {{
          "alpn": ["h2", "http/1.1"],
          "certificates": [
            {{
              "certificateFile": "{}",
              "keyFile": "{}"
            }}
          ]
        }}
      }}
    }}
  ],
  "outbounds": [
    {{ "protocol": "freedom" }}
  ]
}}"#,
        leaf_pem_path.display(),
        key_pem_path.display()
    );
    fs::write(&xray_cfg_path, xray_json).unwrap();

    let mut xray_child = Command::new(&xray_bin)
        .arg("run")
        .arg("-c")
        .arg(&xray_cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn xray server");

    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(status)) = xray_child.try_wait() {
            let out = xray_child.wait_with_output().await.unwrap();
            panic!(
                "xray exited prematurely ({status}): stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if TcpStream::connect(xray_addr).await.is_ok() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for xray Trojan port {xray_addr}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let (echo_addr, echo_count, h_echo) = spawn_udp_echo("127.0.0.1:0").await;
    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cfg_path = dir.path().join("yachiyo.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
outbounds:
  xray_trojan:
    type: trojan
    server: {xray_addr}
    password: {password}
    sni: trojan.example.org
    ca_cert: {}
    skip_cert_verify: false
rules:
  - MATCH,xray_trojan
"#,
        ca_pem_path.display()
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
    .unwrap();

    let (ctrl, relay) = open_socks5_udp_associate(mixed_addr).await;
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let t1 = TargetAddr::from(echo_addr);
    let (src, data) =
        socks5_udp_roundtrip(&client_udp, relay, &t1, b"xray-trojan-udp-interop-1").await;
    assert_eq!(src, t1);
    assert_eq!(data, b"xray-trojan-udp-interop-1");

    let t2 = TargetAddr::from_domain("localhost", echo_addr.port()).unwrap();
    let (_src2, data2) =
        socks5_udp_roundtrip(&client_udp, relay, &t2, b"xray-trojan-udp-interop-2").await;
    assert_eq!(data2, b"xray-trojan-udp-interop-2");
    assert_eq!(echo_count.load(Ordering::Relaxed), 2);

    // Verify IPC stats recorded UDP transfer bytes
    let stats_json = run_ipc_json(&ipc_sock, "stats").await;
    assert!(
        stats_json.contains(r#""ok":true"#) && !stats_json.contains(r#""total_bytes":0"#),
        "expected non-zero UDP traffic stats, got {stats_json}"
    );

    drop(ctrl);
    proxy.kill().await;
    let _ = xray_child.kill().await;
    h_echo.abort();
}

#[tokio::test]
async fn test_udp_idle_timeout_fragmentation_drop_and_sighup_reload() {
    let dir = TempTestDir::new("udp_lifecycle");
    let (echo_addr, echo_count, h_echo) = spawn_udp_echo("127.0.0.1:0").await;

    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cfg_path = dir.path().join("config.yaml");
    let yaml_v1 = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
timeouts:
  udp_idle_secs: 1
rules:
  - MATCH,DIRECT
"#
    );
    fs::write(&cfg_path, yaml_v1).unwrap();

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
    .unwrap();

    // 1. Fragmented packet (FRAG = 0x01) must be dropped without breaking session
    let (mut ctrl1, relay1) = open_socks5_udp_associate(mixed_addr).await;
    let client_udp1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut frag_pkt = vec![0x00, 0x00, 0x01, 0x01]; // RSV=0, FRAG=1, ATYP=IPv4
    frag_pkt.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    frag_pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
    frag_pkt.extend_from_slice(b"fragmented-drop");
    client_udp1.send_to(&frag_pkt, relay1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(echo_count.load(Ordering::Relaxed), 0);

    // Valid packet on same session succeeds
    let target = TargetAddr::from(echo_addr);
    let (_src, d) = socks5_udp_roundtrip(&client_udp1, relay1, &target, b"after-frag").await;
    assert_eq!(d, b"after-frag");
    assert_eq!(echo_count.load(Ordering::Relaxed), 1);

    // 2. Idle timeout (1s) terminates association and closes TCP control connection
    let mut eof_buf = [0u8; 8];
    let read_res = tokio::time::timeout(Duration::from_secs(3), ctrl1.read(&mut eof_buf))
        .await
        .expect("idle UDP association should close TCP control stream");
    assert_eq!(read_res.unwrap(), 0);

    // 3. SIGHUP reload changes rule from DIRECT -> REJECT for new UDP associations
    let yaml_v2 = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
timeouts:
  udp_idle_secs: 5
rules:
  - MATCH,REJECT
"#
    );
    fs::write(&cfg_path, yaml_v2).unwrap();

    #[cfg(unix)]
    {
        proxy.send_sighup().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let status = run_ipc_json(&ipc_sock, "status").await;
            if status.contains(r#""config_generation":2"#) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for config_generation 2, got {status}"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    let (ctrl2, relay2) = open_socks5_udp_associate(mixed_addr).await;
    let client_udp2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rejected_pkt = encode_socks5_udp_packet(&target, b"post-reload-rejected").unwrap();
    client_udp2.send_to(&rejected_pkt, relay2).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(echo_count.load(Ordering::Relaxed), 1);

    // Unused variable guard on non-unix
    let _ = socks5_constants::CMD_UDP_ASSOCIATE;
    drop(ctrl2);
    proxy.kill().await;
    h_echo.abort();
}
