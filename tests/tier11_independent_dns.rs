// SPDX-License-Identifier: AGPL-3.0-only

//! Tier 11 E2E Tests: Independent DNS Resolver (M3.2)
//!
//! Covers:
//! - Independent UDP DNS resolution for DIRECT TCP & UDP with TTL caching
//! - Rule evaluation (`IP-CIDR`) + anti-loop `bootstrap` isolation for proxy servers
//! - Encrypted DoT (`tls://`) & DoH (`https://`) with strict TLS `ca_cert` and bootstrap
//! - Strict no-silent-system-DNS-fallback on TLS/DNS failure, explicit `fallback` & negative cache
//! - SIGHUP hot reload updating DNS configuration and resetting generation resolver

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

use yachiyo_core::{TargetAddr, decode_socks5_udp_packet, encode_socks5_udp_packet};
use yachiyo_e2e::client::{TargetDestination, socks5_connect};
use yachiyo_e2e::echo::{EchoMode, EchoServer};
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
        let path = base.join(format!("yt11_{short}_{pid}_{id}"));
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
// Mock DNS Wire Responder (UDP, DoT, DoH)
// ============================================================================

#[derive(Clone)]
enum MockRecord {
    A(Vec<Ipv4Addr>, u32),
    NxDomain,
    ServFail,
}

fn parse_qname_and_qtype(pkt: &[u8]) -> Option<(String, u16)> {
    if pkt.len() < 12 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if pos + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..pos + len]).to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    Some((labels.join("."), qtype))
}

fn build_dns_reply(query: &[u8], records: &HashMap<String, MockRecord>) -> Option<Vec<u8>> {
    let (domain, qtype) = parse_qname_and_qtype(query)?;
    let mut resp = query.to_vec();
    // Clear counts
    resp[6..12].fill(0);

    match records.get(&domain) {
        Some(MockRecord::ServFail) => {
            resp[2] = 0x81;
            resp[3] = 0x82; // RCODE=2 SERVFAIL
        }
        Some(MockRecord::NxDomain) | None => {
            resp[2] = 0x81;
            resp[3] = 0x83; // RCODE=3 NXDOMAIN
        }
        Some(MockRecord::A(ips, ttl)) => {
            resp[2] = 0x81;
            resp[3] = 0x80; // NOERROR
            if qtype == 1 {
                resp[6..8].copy_from_slice(&(ips.len() as u16).to_be_bytes());
                for ip in ips {
                    resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer
                    resp.extend_from_slice(&1u16.to_be_bytes()); // A
                    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                    resp.extend_from_slice(&ttl.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&ip.octets());
                }
            }
        }
    }
    Some(resp)
}

async fn spawn_mock_udp_dns(
    records: HashMap<String, MockRecord>,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<tokio::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let c_clone = Arc::clone(&count);
    let s_clone = Arc::clone(&seen);

    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if let Some((dom, qtype)) = parse_qname_and_qtype(&buf[..n]) {
                if qtype == 1 {
                    c_clone.fetch_add(1, Ordering::Relaxed);
                }
                s_clone.lock().await.push(dom);
            }
            if let Some(reply) = build_dns_reply(&buf[..n], &records) {
                let _ = sock.send_to(&reply, peer).await;
            }
        }
    });
    (addr, count, seen, handle)
}

// ============================================================================
// Minimal Pure-Rust Ephemeral ECDSA P-256 PKI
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
    der_seq(&[
        der_tlv(0x17, b"250101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ])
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
        .expect("32-byte P-256 scalar not found");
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
            der_name_cn("Yachiyo-DNS-CA"),
            der_validity_2025_2035(),
            der_name_cn("Yachiyo-DNS-CA"),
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
            der_name_cn("Yachiyo-DNS-CA"),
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

async fn run_ipc_json(sock: &Path, subcmd: &str) -> String {
    let sock_str = sock.to_string_lossy().to_string();
    let output = ProxyProcess::run_cli(&[subcmd, "--ipc-path", &sock_str, "--json"])
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "IPC `{subcmd}` failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

// ============================================================================
// Tier 11 Test Cases
// ============================================================================

#[tokio::test]
async fn test_dns_direct_tcp_and_udp_use_independent_udp_dns_with_cache() {
    let dir = TempTestDir::new("dns_udp");
    let mut records = HashMap::new();
    records.insert(
        "app.yachiyo.test".to_string(),
        MockRecord::A(vec![Ipv4Addr::LOCALHOST], 120),
    );
    let (dns_addr, dns_hits, _seen, dns_task) = spawn_mock_udp_dns(records).await;

    let tcp_echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();

    let udp_echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_port = udp_echo_sock.local_addr().unwrap().port();
    let udp_echo_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = udp_echo_sock.recv_from(&mut buf).await {
            let _ = udp_echo_sock.send_to(&buf[..n], peer).await;
        }
    });

    let mixed_addr = ProxyProcess::get_available_addr();
    let cfg_path = dir.path().join("dns.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
dns:
  enable: true
  mode: real-ip
  nameservers:
    - udp://{dns_addr}
rules:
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

    // 1. TCP CONNECT to custom non-OS domain `app.yachiyo.test`
    let mut tcp_s = socks5_connect(
        mixed_addr,
        &TargetDestination::Domain("app.yachiyo.test".to_string(), tcp_echo.port()),
        TEST_TIMEOUT,
    )
    .await
    .expect("TCP CONNECT via independent DNS should succeed");
    tcp_s.write_all(b"dns-tcp-ok").await.unwrap();
    let mut buf = [0u8; 10];
    tcp_s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"dns-tcp-ok");
    let hits_after_tcp = dns_hits.load(Ordering::Relaxed);
    assert_eq!(hits_after_tcp, 1);

    // 2. UDP ASSOCIATE to the same domain hits DNS cache (0 extra DNS A queries!)
    let mut ctrl = TcpStream::connect(mixed_addr).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut m = [0u8; 2];
    ctrl.read_exact(&mut m).await.unwrap();
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);
    let relay_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        u16::from_be_bytes([rep[8], rep[9]]),
    );

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = TargetAddr::from_domain("app.yachiyo.test", udp_echo_port).unwrap();
    let frame = encode_socks5_udp_packet(&target, b"dns-udp-cached").unwrap();
    client_udp.send_to(&frame, relay_addr).await.unwrap();

    let mut rbuf = vec![0u8; 2048];
    let (rn, _) = tokio::time::timeout(TEST_TIMEOUT, client_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let decoded = decode_socks5_udp_packet(&rbuf[..rn]).unwrap();
    assert_eq!(decoded.payload, b"dns-udp-cached");
    assert_eq!(dns_hits.load(Ordering::Relaxed), hits_after_tcp);

    drop(ctrl);
    proxy.kill().await;
    tcp_echo.stop().await;
    udp_echo_task.abort();
    dns_task.abort();
}

#[tokio::test]
async fn test_dns_rule_evaluation_ip_cidr_and_bootstrap_isolation_anti_loop() {
    let dir = TempTestDir::new("dns_boot");

    // Primary nameserver has a TRAP address for proxy.yachiyo.test (192.0.2.250)!
    // If proxy outbound dialing used `nameservers` instead of `bootstrap`, dialing would fail.
    let mut ns_records = HashMap::new();
    ns_records.insert(
        "target.yachiyo.test".to_string(),
        MockRecord::A(vec![Ipv4Addr::LOCALHOST], 60),
    );
    ns_records.insert(
        "proxy.yachiyo.test".to_string(),
        MockRecord::A(vec![Ipv4Addr::new(192, 0, 2, 250)], 60),
    );
    let (ns_addr, _ns_hits, ns_seen, ns_task) = spawn_mock_udp_dns(ns_records).await;

    // Bootstrap DNS resolves proxy.yachiyo.test -> 127.0.0.1
    let mut boot_records = HashMap::new();
    boot_records.insert(
        "proxy.yachiyo.test".to_string(),
        MockRecord::A(vec![Ipv4Addr::LOCALHOST], 60),
    );
    let (boot_addr, boot_hits, boot_seen, boot_task) = spawn_mock_udp_dns(boot_records).await;

    let echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();

    // Mock upstream SOCKS5 server verifying it receives original domain `target.yachiyo.test`
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let echo_addr = echo.addr();
    let saw_domain = Arc::new(AtomicUsize::new(0));
    let saw_domain_c = Arc::clone(&saw_domain);

    let up_task = tokio::spawn(async move {
        let (mut cli, _) = up_listener.accept().await.unwrap();
        let mut auth = [0u8; 3];
        cli.read_exact(&mut auth).await.unwrap();
        cli.write_all(&[0x05, 0x00]).await.unwrap();
        let mut hdr = [0u8; 4];
        cli.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[3], 0x03, "upstream should receive ATYP_DOMAIN");
        let len = cli.read_u8().await.unwrap() as usize;
        let mut dom = vec![0u8; len];
        cli.read_exact(&mut dom).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&dom), "target.yachiyo.test");
        let mut port_b = [0u8; 2];
        cli.read_exact(&mut port_b).await.unwrap();
        saw_domain_c.fetch_add(1, Ordering::Relaxed);

        let mut upstream = TcpStream::connect(echo_addr).await.unwrap();
        cli.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let _ = copy_bidirectional(&mut cli, &mut upstream).await;
    });

    let mixed_addr = ProxyProcess::get_available_addr();
    let cfg_path = dir.path().join("boot.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
dns:
  enable: true
  mode: real-ip
  nameservers:
    - udp://{ns_addr}
  bootstrap:
    - {boot_addr}
outbounds:
  up_socks:
    type: socks5
    server: proxy.yachiyo.test:{up_port}
rules:
  - IP-CIDR,127.0.0.0/8,up_socks
  - MATCH,REJECT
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

    let mut s = socks5_connect(
        mixed_addr,
        &TargetDestination::Domain("target.yachiyo.test".to_string(), echo.port()),
        TEST_TIMEOUT,
    )
    .await
    .expect("bootstrap-isolated SOCKS5 dial + IP-CIDR rule evaluation should succeed");
    s.write_all(b"anti-loop-ok").await.unwrap();
    let mut buf = [0u8; 12];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"anti-loop-ok");

    assert_eq!(saw_domain.load(Ordering::Relaxed), 1);
    assert!(boot_hits.load(Ordering::Relaxed) >= 1);
    let ns_queries = ns_seen.lock().await;
    assert!(ns_queries.contains(&"target.yachiyo.test".to_string()));
    assert!(!ns_queries.contains(&"proxy.yachiyo.test".to_string()));
    let boot_queries = boot_seen.lock().await;
    assert!(boot_queries.contains(&"proxy.yachiyo.test".to_string()));

    drop(s);
    proxy.kill().await;
    echo.stop().await;
    up_task.abort();
    ns_task.abort();
    boot_task.abort();
}

#[tokio::test]
async fn test_dns_dot_and_doh_strict_tls_bootstrap_and_no_system_fallback() {
    let dir = TempTestDir::new("dns_enc");
    let pki = EphemeralPki::generate("dns.yachiyo.test");
    let ca_pem_path = dir.path().join("ca.pem");
    fs::write(
        &ca_pem_path,
        encode_pem_runtime("CERTIFICATE", &pki.ca_cert_der),
    )
    .unwrap();

    let mut boot_records = HashMap::new();
    boot_records.insert(
        "dns.yachiyo.test".to_string(),
        MockRecord::A(vec![Ipv4Addr::LOCALHOST], 60),
    );
    let (boot_addr, boot_hits, _, boot_task) = spawn_mock_udp_dns(boot_records).await;

    let mut enc_records = HashMap::new();
    enc_records.insert(
        "dot.yachiyo.test".to_string(),
        MockRecord::A(vec![Ipv4Addr::LOCALHOST], 60),
    );
    enc_records.insert(
        "doh.yachiyo.test".to_string(),
        MockRecord::A(vec![Ipv4Addr::LOCALHOST], 60),
    );
    let enc_records = Arc::new(enc_records);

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

    // Mock DoT Server
    let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_port = dot_listener.local_addr().unwrap().port();
    let dot_acceptor = acceptor.clone();
    let dot_records = Arc::clone(&enc_records);
    let dot_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = dot_listener.accept().await {
            let acc = dot_acceptor.clone();
            let recs = Arc::clone(&dot_records);
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let mut len_b = [0u8; 2];
                    if tls.read_exact(&mut len_b).await.is_err() {
                        return;
                    }
                    let qlen = u16::from_be_bytes(len_b) as usize;
                    let mut q = vec![0u8; qlen];
                    tls.read_exact(&mut q).await.unwrap();
                    if let Some(resp) = build_dns_reply(&q, &recs) {
                        let rlen = (resp.len() as u16).to_be_bytes();
                        let _ = tls.write_all(&rlen).await;
                        let _ = tls.write_all(&resp).await;
                        let _ = tls.flush().await;
                    }
                }
            });
        }
    });

    // Mock DoH Server (HTTP/1.1 POST /dns-query)
    let doh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_port = doh_listener.local_addr().unwrap().port();
    let doh_acceptor = acceptor;
    let doh_records = Arc::clone(&enc_records);
    let doh_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = doh_listener.accept().await {
            let acc = doh_acceptor.clone();
            let recs = Arc::clone(&doh_records);
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    let hdr_end = loop {
                        let n = match tls.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                    };
                    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                    assert!(hdr_str.starts_with("POST /dns-query HTTP/1.1"));
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap();
                    let mut body = buf[hdr_end + 4..].to_vec();
                    while body.len() < content_len {
                        let n = tls.read(&mut tmp).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_len);
                    let resp = build_dns_reply(&body, &recs).unwrap();
                    let http_resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp.len()
                    );
                    let _ = tls.write_all(http_resp.as_bytes()).await;
                    let _ = tls.write_all(&resp).await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();

    // 1. Test DoT with strict CA verification + bootstrap
    let mixed_dot = ProxyProcess::get_available_addr();
    let dot_cfg = dir.path().join("dot.yaml");
    fs::write(
        &dot_cfg,
        format!(
            r#"
schema_version: 1
listeners:
  mixed: {mixed_dot}
dns:
  enable: true
  nameservers:
    - tls://dns.yachiyo.test:{dot_port}
  bootstrap:
    - {boot_addr}
  ca_cert: {}
rules:
  - MATCH,DIRECT
"#,
            ca_pem_path.display()
        ),
    )
    .unwrap();
    let mut proxy_dot = ProxyProcess::start(ProxyConfig {
        mixed_addr: Some(mixed_dot),
        extra_args: vec![
            "--config".to_string(),
            dot_cfg.to_string_lossy().to_string(),
        ],
        ..Default::default()
    })
    .await
    .unwrap();

    let mut s_dot = socks5_connect(
        mixed_dot,
        &TargetDestination::Domain("dot.yachiyo.test".to_string(), echo.port()),
        TEST_TIMEOUT,
    )
    .await
    .expect("DoT resolution should succeed");
    s_dot.write_all(b"dot-ok").await.unwrap();
    let mut b = [0u8; 6];
    s_dot.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"dot-ok");
    proxy_dot.kill().await;

    // 2. Test DoH with strict CA verification + bootstrap
    let mixed_doh = ProxyProcess::get_available_addr();
    let doh_cfg = dir.path().join("doh.yaml");
    fs::write(
        &doh_cfg,
        format!(
            r#"
schema_version: 1
listeners:
  mixed: {mixed_doh}
dns:
  enable: true
  nameservers:
    - https://dns.yachiyo.test:{doh_port}/dns-query
  bootstrap:
    - {boot_addr}
  ca_cert: {}
rules:
  - MATCH,DIRECT
"#,
            ca_pem_path.display()
        ),
    )
    .unwrap();
    let mut proxy_doh = ProxyProcess::start(ProxyConfig {
        mixed_addr: Some(mixed_doh),
        extra_args: vec![
            "--config".to_string(),
            doh_cfg.to_string_lossy().to_string(),
        ],
        ..Default::default()
    })
    .await
    .unwrap();

    let mut s_doh = socks5_connect(
        mixed_doh,
        &TargetDestination::Domain("doh.yachiyo.test".to_string(), echo.port()),
        TEST_TIMEOUT,
    )
    .await
    .expect("DoH resolution should succeed");
    s_doh.write_all(b"doh-ok").await.unwrap();
    let mut b2 = [0u8; 6];
    s_doh.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"doh-ok");
    proxy_doh.kill().await;

    // 3. Test DoH WITHOUT custom ca_cert -> TLS verification MUST fail and NEVER fall back to OS DNS (even for localhost!)
    let mixed_bad = ProxyProcess::get_available_addr();
    let bad_cfg = dir.path().join("doh_untrusted.yaml");
    fs::write(
        &bad_cfg,
        format!(
            r#"
schema_version: 1
listeners:
  mixed: {mixed_bad}
dns:
  enable: true
  nameservers:
    - https://dns.yachiyo.test:{doh_port}/dns-query
  bootstrap:
    - {boot_addr}
  skip_cert_verify: false
rules:
  - MATCH,DIRECT
"#
        ),
    )
    .unwrap();
    let mut proxy_bad = ProxyProcess::start(ProxyConfig {
        mixed_addr: Some(mixed_bad),
        extra_args: vec![
            "--config".to_string(),
            bad_cfg.to_string_lossy().to_string(),
        ],
        ..Default::default()
    })
    .await
    .unwrap();

    let res = socks5_connect(
        mixed_bad,
        &TargetDestination::Domain("localhost".to_string(), echo.port()),
        TEST_TIMEOUT,
    )
    .await;
    assert!(
        res.is_err(),
        "DoH TLS verification failure MUST NOT silently fall back to OS system DNS"
    );
    assert!(boot_hits.load(Ordering::Relaxed) >= 3);

    proxy_bad.kill().await;
    echo.stop().await;
    dot_task.abort();
    doh_task.abort();
    boot_task.abort();
}

#[tokio::test]
async fn test_dns_fallback_negative_cache_and_sighup_reload() {
    let dir = TempTestDir::new("dns_fb_rel");

    // Primary returns SERVFAIL for fallback.yachiyo.test, NXDOMAIN for localhost (to verify no OS fallback)
    let mut prim_records = HashMap::new();
    prim_records.insert("fallback.yachiyo.test".to_string(), MockRecord::ServFail);
    prim_records.insert("localhost".to_string(), MockRecord::NxDomain);
    let (prim_addr, prim_hits, _, prim_task) = spawn_mock_udp_dns(prim_records).await;

    // Fallback resolves fallback.yachiyo.test -> 127.0.0.1
    let mut fb_records = HashMap::new();
    fb_records.insert(
        "fallback.yachiyo.test".to_string(),
        MockRecord::A(vec![Ipv4Addr::LOCALHOST], 60),
    );
    let (fb_addr, fb_hits, _, fb_task) = spawn_mock_udp_dns(fb_records).await;

    // Reload target DNS server resolves reloaded.yachiyo.test -> 127.0.0.1
    let mut rel_records = HashMap::new();
    rel_records.insert(
        "reloaded.yachiyo.test".to_string(),
        MockRecord::A(vec![Ipv4Addr::LOCALHOST], 60),
    );
    let (rel_addr, rel_hits, _, rel_task) = spawn_mock_udp_dns(rel_records).await;

    let echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();

    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cfg_path = dir.path().join("config.yaml");

    fs::write(
        &cfg_path,
        format!(
            r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
dns:
  enable: true
  nameservers:
    - udp://{prim_addr}
  fallback:
    - udp://{fb_addr}
  negative_ttl_secs: 60
rules:
  - MATCH,DIRECT
"#
        ),
    )
    .unwrap();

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

    // 1. Primary SERVFAIL triggers explicit fallback
    let mut s = socks5_connect(
        mixed_addr,
        &TargetDestination::Domain("fallback.yachiyo.test".to_string(), echo.port()),
        TEST_TIMEOUT,
    )
    .await
    .expect("fallback DNS should succeed when primary returns SERVFAIL");
    s.write_all(b"fb-ok").await.unwrap();
    let mut b = [0u8; 5];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"fb-ok");
    assert_eq!(fb_hits.load(Ordering::Relaxed), 1);

    // 2. Primary NXDOMAIN for `localhost` must fail & populate negative cache (2nd attempt sends 0 extra queries)
    let r1 = socks5_connect(
        mixed_addr,
        &TargetDestination::Domain("localhost".to_string(), echo.port()),
        TEST_TIMEOUT,
    )
    .await;
    assert!(r1.is_err());
    let hits_after_nx1 = prim_hits.load(Ordering::Relaxed);

    let r2 = socks5_connect(
        mixed_addr,
        &TargetDestination::Domain("localhost".to_string(), echo.port()),
        TEST_TIMEOUT,
    )
    .await;
    assert!(r2.is_err());
    assert_eq!(
        prim_hits.load(Ordering::Relaxed),
        hits_after_nx1,
        "negative cache should prevent redundant upstream queries for NXDOMAIN"
    );

    // 3. SIGHUP reload swaps resolver to `rel_addr`
    fs::write(
        &cfg_path,
        format!(
            r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
dns:
  enable: true
  nameservers:
    - udp://{rel_addr}
rules:
  - MATCH,DIRECT
"#
        ),
    )
    .unwrap();

    #[cfg(unix)]
    {
        proxy.send_sighup().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let status = run_ipc_json(&ipc_sock, "status").await;
            if status.contains(r#""config_generation":2"#) {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    let mut s_rel = socks5_connect(
        mixed_addr,
        &TargetDestination::Domain("reloaded.yachiyo.test".to_string(), echo.port()),
        TEST_TIMEOUT,
    )
    .await
    .expect("reloaded DNS nameserver should resolve reloaded.yachiyo.test");
    s_rel.write_all(b"rel-ok").await.unwrap();
    let mut b2 = [0u8; 6];
    s_rel.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"rel-ok");
    assert_eq!(rel_hits.load(Ordering::Relaxed), 1);

    proxy.kill().await;
    echo.stop().await;
    prim_task.abort();
    fb_task.abort();
    rel_task.abort();
}
