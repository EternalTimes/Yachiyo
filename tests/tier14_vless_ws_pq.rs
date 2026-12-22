// SPDX-License-Identifier: AGPL-3.0-only

//! Tier 14 E2E Tests: VLESS + TLS 1.3 (PQ `X25519MLKEM768`) & RFC 6455 WebSocket Transport
//!
//! Covers:
//! - CLI `--check` validation for `type: vless`, `transport: { type: ws }` (on VLESS and Trojan),
//!   invalid UUID rejection, CRLF WebSocket path/header rejection, and zero UUID leakage.
//! - Self-contained pure-Rust TLS 1.3 (`X25519MLKEM768`) + RFC 6455 WebSocket + VLESS v0 mock
//!   server E2E test (TCP echo + half-close & UDP relay) — runs everywhere including CI without Xray.
//! - Independent `Xray` server interop test covering:
//!   1. VLESS + TLS 1.3 (TCP + 24KB + half-close + UDP) + live `X25519MLKEM768` verification
//!   2. VLESS + WebSocket (`/vless-ws`) + TLS 1.3 (TCP + UDP)
//!   3. Trojan + WebSocket (`/trojan-ws`) + TLS 1.3 (TCP)

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::Command;
use tokio_rustls::TlsAcceptor;

use yachiyo_core::{
    TargetAddr, VLESS_CMD_TCP, VLESS_CMD_UDP, VLESS_VERSION, VlessUuid, compute_websocket_accept,
    decode_socks5_udp_packet, encode_base64, encode_socks5_udp_packet, encode_vless_udp_packet,
    modern_crypto_provider, read_vless_udp_packet,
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
        let path = base.join(format!("yt14_{short}_{pid}_{id}"));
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
// Minimal Pure-Rust Ephemeral ECDSA P-256 PKI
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
    let mut out = Vec::with_capacity(1 + 3 + value.len());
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

fn der_int_positive(bytes: &[u8]) -> Vec<u8> {
    let mut val = Vec::with_capacity(bytes.len() + 1);
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        val.push(0x00);
    }
    val.extend_from_slice(bytes);
    der_tlv(0x02, &val)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut val = Vec::with_capacity(bytes.len() + 1);
    val.push(unused_bits);
    val.extend_from_slice(bytes);
    der_tlv(0x03, &val)
}

fn der_common_name_dn(cn: &str) -> Vec<u8> {
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0C, cn.as_bytes());
    der_seq(&[der_set(&[der_seq(&[oid_cn, cn_val])])])
}

fn der_spki_p256(uncompressed_pub: &[u8]) -> Vec<u8> {
    let oid_ec_pub = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
    let oid_p256 = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
    der_seq(&[
        der_seq(&[oid_ec_pub, oid_p256]),
        der_bit_string(0, uncompressed_pub),
    ])
}

fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut fields = vec![der_tlv(0x06, oid)];
    if critical {
        fields.push(der_tlv(0x01, &[0xFF]));
    }
    fields.push(der_tlv(0x04, value_der));
    der_seq(&fields)
}

fn sign_x509_v3(
    serial: &[u8],
    issuer_dn: Vec<u8>,
    subject_dn: Vec<u8>,
    subject_pub: &[u8],
    extensions: Vec<Vec<u8>>,
    issuer_key: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
    )]);
    let version_v3 = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let validity = der_seq(&[
        der_tlv(0x17, b"250101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ]);
    let spki = der_spki_p256(subject_pub);
    let ext_block = der_tlv(0xA3, &der_seq(&extensions));

    let tbs = der_seq(&[
        version_v3,
        der_int_positive(serial),
        sig_alg.clone(),
        issuer_dn,
        validity,
        subject_dn,
        spki,
        ext_block,
    ]);
    let sig = issuer_key.sign(rng, &tbs).expect("ECDSA sign failed");
    der_seq(&[tbs, sig_alg, der_bit_string(0, sig.as_ref())])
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

struct EphemeralPki {
    ca_cert_der: Vec<u8>,
    leaf_cert_der: Vec<u8>,
    leaf_key_pkcs8_v1_der: Vec<u8>,
}

impl EphemeralPki {
    fn generate(san_dns: &str) -> Self {
        let rng = SystemRandom::new();
        let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8.as_ref(), &rng)
                .unwrap();

        let leaf_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
                .unwrap();

        let ca_dn = der_common_name_dn("Yachiyo Tier14 Ephemeral CA");
        let leaf_dn = der_common_name_dn(san_dns);

        let ca_exts = vec![
            der_extension(
                &[0x55, 0x1D, 0x13],
                true,
                &der_seq(&[der_tlv(0x01, &[0xFF])]),
            ),
            der_extension(&[0x55, 0x1D, 0x0F], true, &der_bit_string(2, &[0x04])),
        ];
        let ca_cert_der = sign_x509_v3(
            &[0x01, 0x00, 0x01],
            ca_dn.clone(),
            ca_dn.clone(),
            ca_kp.public_key().as_ref(),
            ca_exts,
            &ca_kp,
            &rng,
        );

        let san_value = der_seq(&[
            der_tlv(0x82, san_dns.as_bytes()),
            der_tlv(0x87, &[127, 0, 0, 1]),
        ]);
        let eku_server_auth = der_seq(&[der_tlv(
            0x06,
            &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
        )]);
        let leaf_exts = vec![
            der_extension(&[0x55, 0x1D, 0x13], true, &der_seq(&[])),
            der_extension(&[0x55, 0x1D, 0x0F], true, &der_bit_string(7, &[0x80])),
            der_extension(&[0x55, 0x1D, 0x25], false, &eku_server_auth),
            der_extension(&[0x55, 0x1D, 0x11], false, &san_value),
        ];
        let leaf_cert_der = sign_x509_v3(
            &[0x01, 0x00, 0x02],
            ca_dn,
            leaf_dn,
            leaf_kp.public_key().as_ref(),
            leaf_exts,
            &ca_kp,
            &rng,
        );

        let leaf_key_pkcs8_v1_der =
            ring_p256_pkcs8_to_v1_der(leaf_pkcs8.as_ref(), leaf_kp.public_key().as_ref());

        Self {
            ca_cert_der,
            leaf_cert_der,
            leaf_key_pkcs8_v1_der,
        }
    }

    fn build_pq_tls13_acceptor(&self) -> TlsAcceptor {
        let mut cfg = rustls::ServerConfig::builder_with_provider(modern_crypto_provider(false))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(self.leaf_cert_der.clone()),
                    CertificateDer::from(self.ca_cert_der.clone()),
                ],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_pkcs8_v1_der.clone())),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
        TlsAcceptor::from(Arc::new(cfg))
    }
}

// ============================================================================
// Test Helpers
// ============================================================================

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

// ============================================================================
// Self-Contained Pure-Rust Mock TLS 1.3 (PQ) + WebSocket + VLESS Server
// ============================================================================

async fn ws_server_read_frame<R: AsyncReadExt + Unpin>(
    rd: &mut R,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    match rd.read_exact(&mut hdr[..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    rd.read_exact(&mut hdr[1..2]).await?;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    assert!(masked, "client WS frames must be masked per RFC 6455");
    let len7 = (hdr[1] & 0x7F) as usize;
    let payload_len = if len7 <= 125 {
        len7
    } else if len7 == 126 {
        let mut b = [0u8; 2];
        rd.read_exact(&mut b).await?;
        u16::from_be_bytes(b) as usize
    } else {
        let mut b = [0u8; 8];
        rd.read_exact(&mut b).await?;
        u64::from_be_bytes(b) as usize
    };
    let mut mask = [0u8; 4];
    rd.read_exact(&mut mask).await?;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        rd.read_exact(&mut payload).await?;
    }
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    Ok(Some((opcode, payload)))
}

async fn ws_server_write_binary<W: AsyncWriteExt + Unpin>(
    wr: &mut W,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x82); // FIN=1, opcode=Binary
    if payload.len() <= 125 {
        out.push(payload.len() as u8);
    } else if payload.len() <= 65_535 {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    wr.write_all(&out).await?;
    wr.flush().await
}

async fn spawn_mock_vless_ws_server(
    pki: &EphemeralPki,
    expected_uuid: VlessUuid,
    expected_path: &'static str,
    expected_host: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = pki.build_pq_tls13_acceptor();

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut tls = match acceptor.accept(tcp).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                // Verify PQ hybrid X25519MLKEM768 was negotiated!
                let kx = tls
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .expect("kx group");
                assert_eq!(kx.name(), rustls::NamedGroup::X25519MLKEM768);

                // Read HTTP/1.1 WebSocket Upgrade request
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                let hdr_end = loop {
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    let n = match tls.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    req_buf.extend_from_slice(&tmp[..n]);
                };
                let hdr_text = std::str::from_utf8(&req_buf[..hdr_end]).unwrap();
                let mut lines = hdr_text.split("\r\n");
                let req_line = lines.next().unwrap();
                assert!(
                    req_line.starts_with(&format!("GET {expected_path} HTTP/1.1")),
                    "unexpected WS path: {req_line}"
                );
                let mut ws_key = None;
                let mut host_seen = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("sec-websocket-key") {
                            ws_key = Some(v.trim().to_string());
                        } else if k.eq_ignore_ascii_case("host") {
                            host_seen = Some(v.trim().to_string());
                        }
                    }
                }
                assert_eq!(host_seen.as_deref(), Some(expected_host));
                let accept = compute_websocket_accept(&ws_key.unwrap());
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                tls.write_all(resp.as_bytes()).await.unwrap();
                tls.flush().await.unwrap();

                // Read first WS binary frame containing VLESS request header (+ optional data)
                let Some((0x02, first_frame)) = ws_server_read_frame(&mut tls).await.unwrap()
                else {
                    return;
                };
                assert_eq!(first_frame[0], VLESS_VERSION);
                assert_eq!(&first_frame[1..17], expected_uuid.as_bytes());
                let addons_len = first_frame[17] as usize;
                let mut idx = 18 + addons_len;
                let cmd = first_frame[idx];
                idx += 1;
                let port = u16::from_be_bytes([first_frame[idx], first_frame[idx + 1]]);
                idx += 2;
                let atyp = first_frame[idx];
                idx += 1;
                let target_ip: IpAddr = match atyp {
                    0x01 => {
                        let ip = IpAddr::V4(Ipv4Addr::new(
                            first_frame[idx],
                            first_frame[idx + 1],
                            first_frame[idx + 2],
                            first_frame[idx + 3],
                        ));
                        idx += 4;
                        ip
                    }
                    0x03 => {
                        let octets: [u8; 16] = first_frame[idx..idx + 16].try_into().unwrap();
                        idx += 16;
                        IpAddr::V6(Ipv6Addr::from(octets))
                    }
                    _ => return,
                };
                let target_addr = SocketAddr::new(target_ip, port);
                let init_payload = &first_frame[idx..];

                // Send VLESS response header [0x00, 0x00]
                ws_server_write_binary(&mut tls, &[VLESS_VERSION, 0x00])
                    .await
                    .unwrap();

                if cmd == VLESS_CMD_TCP {
                    let mut remote = TcpStream::connect(target_addr).await.unwrap();
                    if !init_payload.is_empty() {
                        remote.write_all(init_payload).await.unwrap();
                    }
                    let (mut tls_rd, mut tls_wr) = tokio::io::split(tls);
                    let (mut rem_rd, mut rem_wr) = remote.into_split();

                    let c2r = tokio::spawn(async move {
                        while let Ok(Some((op, data))) = ws_server_read_frame(&mut tls_rd).await {
                            if op == 0x08 {
                                let _ = rem_wr.shutdown().await;
                                break;
                            }
                            if (op == 0x02 || op == 0x00) && rem_wr.write_all(&data).await.is_err()
                            {
                                break;
                            }
                        }
                    });
                    let r2c = tokio::spawn(async move {
                        let mut buf = [0u8; 8192];
                        while let Ok(n) = rem_rd.read(&mut buf).await {
                            if n == 0 {
                                let _ = tls_wr.write_all(&[0x88, 0x00]).await;
                                let _ = tls_wr.shutdown().await;
                                break;
                            }
                            if ws_server_write_binary(&mut tls_wr, &buf[..n])
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                    let _ = tokio::join!(c2r, r2c);
                } else if cmd == VLESS_CMD_UDP {
                    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let mut stream_buf = init_payload.to_vec();
                    let mut recv_buf = vec![0u8; 65_535];
                    loop {
                        while stream_buf.len() >= 2 {
                            let len = u16::from_be_bytes([stream_buf[0], stream_buf[1]]) as usize;
                            if stream_buf.len() < 2 + len {
                                break;
                            }
                            let pkt = stream_buf[2..2 + len].to_vec();
                            stream_buf.drain(..2 + len);
                            udp.send_to(&pkt, target_addr).await.unwrap();
                            let (n, _) = udp.recv_from(&mut recv_buf).await.unwrap();
                            let framed = encode_vless_udp_packet(&recv_buf[..n]).unwrap();
                            ws_server_write_binary(&mut tls, &framed).await.unwrap();
                        }
                        match ws_server_read_frame(&mut tls).await {
                            Ok(Some((0x02 | 0x00, data))) => stream_buf.extend_from_slice(&data),
                            _ => break,
                        }
                    }
                }
            });
        }
    });

    (addr, handle)
}

// ============================================================================
// Tier 14 Test Cases
// ============================================================================

#[tokio::test]
async fn test_vless_and_ws_cli_validation_and_secret_redaction() {
    let dir = TempTestDir::new("vl_chk");
    let bin = yachiyo_e2e::proxy::find_yachiyo_binary().expect("yachiyo binary should exist");
    let secret_uuid = "12345678-90ab-cdef-1234-567890abcdef";

    // 1. Valid VLESS + WS & Trojan + WS config passes `--check` without leaking UUID
    let valid_path = dir.path().join("valid_vless_ws.yaml");
    let valid_yaml = format!(
        r#"
schema_version: 1
outbounds:
  vless_ws:
    type: vless
    server: 192.0.2.1:443
    uuid: {secret_uuid}
    sni: vless.example.org
    transport:
      type: ws
      path: /vless-ws
      host: cdn.example.org
      headers:
        X-Custom-Client: yachiyo
  trojan_ws:
    type: trojan
    server: 192.0.2.2:443
    password: dummy-trojan-ws-pass
    sni: trojan.example.org
    transport:
      type: ws
      path: /trojan-ws
rules:
  - DOMAIN-SUFFIX,example.org,vless_ws
  - MATCH,trojan_ws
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
        "valid VLESS/Trojan WS config should pass --check: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains(secret_uuid),
        "UUID must not appear in CLI output"
    );

    // 2. Invalid UUID fails `--check`
    let bad_uuid_path = dir.path().join("bad_uuid.yaml");
    fs::write(
        &bad_uuid_path,
        r#"
schema_version: 1
outbounds:
  vless_bad:
    type: vless
    server: 192.0.2.1:443
    uuid: not-a-valid-uuid
rules:
  - MATCH,vless_bad
"#,
    )
    .unwrap();
    let out = Command::new(&bin)
        .args(["--config", bad_uuid_path.to_str().unwrap(), "--check"])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success(), "invalid UUID must fail --check");

    // 3. CRLF injection in WebSocket path fails `--check`
    let bad_ws_path = dir.path().join("bad_ws.yaml");
    fs::write(
        &bad_ws_path,
        format!(
            r#"
schema_version: 1
outbounds:
  vless_bad_ws:
    type: vless
    server: 192.0.2.1:443
    uuid: {secret_uuid}
    transport:
      type: ws
      path: "/ws\r\nX-Injected: 1"
rules:
  - MATCH,vless_bad_ws
"#
        ),
    )
    .unwrap();
    let out = Command::new(&bin)
        .args(["--config", bad_ws_path.to_str().unwrap(), "--check"])
        .output()
        .await
        .unwrap();
    assert!(
        !out.status.success(),
        "CRLF injection in WebSocket path must fail --check"
    );

    // 4. Verify read_vless_udp_packet helper directly
    let framed = encode_vless_udp_packet(b"vless-udp-unit").unwrap();
    let mut cursor = std::io::Cursor::new(framed);
    let decoded = read_vless_udp_packet(&mut cursor).await.unwrap().unwrap();
    assert_eq!(decoded, b"vless-udp-unit");
}

#[tokio::test]
async fn test_vless_ws_tls_self_contained_mock_tcp_and_udp() {
    let dir = TempTestDir::new("vl_mck");
    let pki = EphemeralPki::generate("vless-mock.example.org");
    let ca_pem_path = dir.path().join("ca.pem");
    fs::write(
        &ca_pem_path,
        encode_pem_runtime("CERTIFICATE", &pki.ca_cert_der),
    )
    .unwrap();

    let uuid_str = "a1b2c3d4-e5f6-4789-abcd-ef0123456789";
    let uuid: VlessUuid = uuid_str.parse().unwrap();
    let (vless_addr, server_task) =
        spawn_mock_vless_ws_server(&pki, uuid, "/mock-vless", "cdn-mock.example.org").await;

    let tcp_echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo().await;

    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cfg_path = dir.path().join("config.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
outbounds:
  vless_mock:
    type: vless
    server: {vless_addr}
    uuid: {uuid_str}
    sni: vless-mock.example.org
    ca_cert: {}
    skip_cert_verify: false
    transport:
      type: ws
      path: /mock-vless
      host: cdn-mock.example.org
rules:
  - MATCH,vless_mock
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
    .expect("yachiyo should start with VLESS+WS mock outbound");

    // 1. TCP echo + half-close over VLESS + WS + PQ TLS 1.3
    let mut s = socks5_connect(
        mixed_addr,
        &TargetDestination::from_socket_addr(tcp_echo.addr()),
        TEST_TIMEOUT,
    )
    .await
    .expect("SOCKS5 -> Yachiyo -> VLESS+WS+PQ-TLS1.3 should connect");
    echo_roundtrip(&mut s, b"hello-vless-ws-pq-mock").await;
    s.write_all(b"vless-ws-half-close").await.unwrap();
    s.shutdown().await.unwrap();
    let mut tail = Vec::new();
    tokio::time::timeout(TEST_TIMEOUT, s.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tail, b"vless-ws-half-close");

    // 2. UDP echo over SOCKS5 UDP ASSOCIATE -> VLESS UDP + WS + PQ TLS 1.3
    let (_ctrl, relay_addr) = open_socks5_udp_associate(mixed_addr).await;
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = TargetAddr::from(udp_echo_addr);
    for seq in 0..3 {
        let msg = format!("vless-ws-udp-{seq}");
        let (src, echoed) =
            socks5_udp_roundtrip(&client_udp, relay_addr, &udp_target, msg.as_bytes()).await;
        assert_eq!(src, udp_target);
        assert_eq!(echoed, msg.as_bytes());
    }

    proxy.kill().await;
    tcp_echo.stop().await;
    udp_echo_task.abort();
    server_task.abort();
}

#[tokio::test]
async fn test_vless_and_trojan_ws_xray_interop_with_pq() {
    let Some(xray_bin) = find_xray_binary() else {
        eprintln!("skipping Xray VLESS/WS interop test: xray binary not found in PATH");
        return;
    };

    let dir = TempTestDir::new("vl_xr");
    let pki = EphemeralPki::generate("vless-xray.example.org");
    let ca_pem_path = dir.path().join("ca.pem");
    let leaf_cert_pem_path = dir.path().join("server.crt");
    let leaf_key_pem_path = dir.path().join("server.key");
    fs::write(
        &ca_pem_path,
        encode_pem_runtime("CERTIFICATE", &pki.ca_cert_der),
    )
    .unwrap();
    fs::write(
        &leaf_cert_pem_path,
        format!(
            "{}{}",
            encode_pem_runtime("CERTIFICATE", &pki.leaf_cert_der),
            encode_pem_runtime("CERTIFICATE", &pki.ca_cert_der)
        ),
    )
    .unwrap();
    fs::write(
        &leaf_key_pem_path,
        encode_pem_runtime("PRIVATE KEY", &pki.leaf_key_pkcs8_v1_der),
    )
    .unwrap();

    let vless_tls_addr = ProxyProcess::get_available_addr();
    let vless_ws_addr = ProxyProcess::get_available_addr();
    let trojan_ws_addr = ProxyProcess::get_available_addr();

    let uuid_str = "22222222-3333-4444-5555-666666666666";
    let trojan_pass = "tier14-xray-trojan-ws-pass";

    let tcp_echo_vless_tls = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();
    let (udp_echo_vless_tls, udp_task_1) = spawn_udp_echo().await;

    let tcp_echo_vless_ws = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();
    let (udp_echo_vless_ws, udp_task_2) = spawn_udp_echo().await;

    let tcp_echo_trojan_ws = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();

    let cert_p = leaf_cert_pem_path.to_str().unwrap();
    let key_p = leaf_key_pem_path.to_str().unwrap();

    let xray_cfg_path = dir.path().join("xray_vless_ws.json");
    let xray_json = format!(
        r#"{{
          "log": {{ "loglevel": "warning" }},
          "inbounds": [
            {{
              "listen": "127.0.0.1",
              "port": {vless_tls_port},
              "protocol": "vless",
              "settings": {{
                "clients": [{{ "id": "{uuid_str}" }}],
                "decryption": "none"
              }},
              "streamSettings": {{
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {{
                  "certificates": [{{ "certificateFile": "{cert_p}", "keyFile": "{key_p}" }}]
                }}
              }}
            }},
            {{
              "listen": "127.0.0.1",
              "port": {vless_ws_port},
              "protocol": "vless",
              "settings": {{
                "clients": [{{ "id": "{uuid_str}" }}],
                "decryption": "none"
              }},
              "streamSettings": {{
                "network": "ws",
                "wsSettings": {{
                  "path": "/vless-ws",
                  "host": "ws.example.org"
                }},
                "security": "tls",
                "tlsSettings": {{
                  "certificates": [{{ "certificateFile": "{cert_p}", "keyFile": "{key_p}" }}]
                }}
              }}
            }},
            {{
              "listen": "127.0.0.1",
              "port": {trojan_ws_port},
              "protocol": "trojan",
              "settings": {{
                "clients": [{{ "password": "{trojan_pass}" }}]
              }},
              "streamSettings": {{
                "network": "ws",
                "wsSettings": {{
                  "path": "/trojan-ws",
                  "host": "ws.example.org"
                }},
                "security": "tls",
                "tlsSettings": {{
                  "certificates": [{{ "certificateFile": "{cert_p}", "keyFile": "{key_p}" }}]
                }}
              }}
            }}
          ],
          "outbounds": [{{ "protocol": "freedom" }}]
        }}"#,
        vless_tls_port = vless_tls_addr.port(),
        vless_ws_port = vless_ws_addr.port(),
        trojan_ws_port = trojan_ws_addr.port(),
    );
    fs::write(&xray_cfg_path, xray_json).unwrap();

    let mut xray_child = Command::new(&xray_bin)
        .args(["run", "-c", xray_cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to start xray VLESS/WS server");

    wait_tcp_ready(vless_tls_addr).await;
    wait_tcp_ready(vless_ws_addr).await;
    wait_tcp_ready(trojan_ws_addr).await;

    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cfg_path = dir.path().join("yachiyo_vless_ws.yaml");
    let ca_p = ca_pem_path.display();
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
outbounds:
  vless_tls:
    type: vless
    server: {vless_tls_addr}
    uuid: {uuid_str}
    sni: vless-xray.example.org
    ca_cert: {ca_p}
    skip_cert_verify: false
  vless_ws:
    type: vless
    server: {vless_ws_addr}
    uuid: {uuid_str}
    sni: vless-xray.example.org
    ca_cert: {ca_p}
    skip_cert_verify: false
    transport:
      type: ws
      path: /vless-ws
      host: ws.example.org
  trojan_ws:
    type: trojan
    server: {trojan_ws_addr}
    password: {trojan_pass}
    sni: vless-xray.example.org
    ca_cert: {ca_p}
    skip_cert_verify: false
    transport:
      type: ws
      path: /trojan-ws
      host: ws.example.org
rules:
  - DST-PORT,{p1},vless_tls
  - DST-PORT,{u1},vless_tls
  - DST-PORT,{p2},vless_ws
  - DST-PORT,{u2},vless_ws
  - DST-PORT,{p3},trojan_ws
  - MATCH,REJECT
"#,
        p1 = tcp_echo_vless_tls.port(),
        u1 = udp_echo_vless_tls.port(),
        p2 = tcp_echo_vless_ws.port(),
        u2 = udp_echo_vless_ws.port(),
        p3 = tcp_echo_trojan_ws.port(),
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
    .expect("yachiyo should start against Xray VLESS/WS server");

    // 1. VLESS + TLS 1.3 (TCP echo + 24KB + half-close + UDP echo)
    {
        let mut s = socks5_connect(
            mixed_addr,
            &TargetDestination::from_socket_addr(tcp_echo_vless_tls.addr()),
            TEST_TIMEOUT,
        )
        .await
        .expect("VLESS+TLS TCP connect failed");
        echo_roundtrip(&mut s, b"hello-vless-tls13-pq").await;
        echo_roundtrip(&mut s, &vec![0xA5u8; 24_000]).await;
        s.write_all(b"vless-tls-fin").await.unwrap();
        s.shutdown().await.unwrap();
        let mut tail = vec![0u8; b"vless-tls-fin".len()];
        tokio::time::timeout(TEST_TIMEOUT, s.read_exact(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tail, b"vless-tls-fin");

        let (_ctrl, relay_addr) = open_socks5_udp_associate(mixed_addr).await;
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = TargetAddr::from(udp_echo_vless_tls);
        for seq in 0..3 {
            let msg = format!("xray-vless-tls-udp-{seq}");
            let (src, echoed) =
                socks5_udp_roundtrip(&client_udp, relay_addr, &udp_target, msg.as_bytes()).await;
            assert_eq!(src, udp_target);
            assert_eq!(echoed, msg.as_bytes());
        }
    }

    // 2. VLESS + WebSocket + TLS 1.3 (TCP echo + 24KB + UDP echo)
    {
        let mut s = socks5_connect(
            mixed_addr,
            &TargetDestination::from_socket_addr(tcp_echo_vless_ws.addr()),
            TEST_TIMEOUT,
        )
        .await
        .expect("VLESS+WS+TLS TCP connect failed");
        echo_roundtrip(&mut s, b"hello-vless-ws-tls13").await;
        echo_roundtrip(&mut s, &vec![0x3Cu8; 24_000]).await;

        let (_ctrl, relay_addr) = open_socks5_udp_associate(mixed_addr).await;
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = TargetAddr::from(udp_echo_vless_ws);
        for seq in 0..3 {
            let msg = format!("xray-vless-ws-udp-{seq}");
            let (src, echoed) =
                socks5_udp_roundtrip(&client_udp, relay_addr, &udp_target, msg.as_bytes()).await;
            assert_eq!(src, udp_target);
            assert_eq!(echoed, msg.as_bytes());
        }
    }

    // 3. Trojan + WebSocket + TLS 1.3 (TCP echo + 24KB)
    {
        let mut s = socks5_connect(
            mixed_addr,
            &TargetDestination::from_socket_addr(tcp_echo_trojan_ws.addr()),
            TEST_TIMEOUT,
        )
        .await
        .expect("Trojan+WS+TLS TCP connect failed");
        echo_roundtrip(&mut s, b"hello-trojan-ws-tls13").await;
        echo_roundtrip(&mut s, &vec![0x77u8; 24_000]).await;
    }

    // 4. Verify live PQ X25519MLKEM768 negotiation against Xray VLESS TLS 1.3 endpoint
    {
        let ca_certs = yachiyo_core::load_ca_certs_from_file(&ca_pem_path).unwrap();
        let tls_cfg = yachiyo_core::build_tls_client_config_with_options(
            &["h2".to_string(), "http/1.1".to_string()],
            false,
            false,
            &ca_certs,
        )
        .unwrap();
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(vless_tls_addr).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("vless-xray.example.org").unwrap();
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .expect("PQ TLS 1.3 handshake with Xray VLESS should succeed");
        let negotiated_kx = tls_stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .expect("negotiated key exchange group should be present");
        assert_eq!(
            negotiated_kx.name(),
            rustls::NamedGroup::X25519MLKEM768,
            "expected X25519MLKEM768 negotiation with Xray VLESS, got {:?}",
            negotiated_kx.name()
        );
    }

    proxy.kill().await;
    let _ = xray_child.kill().await;
    tcp_echo_vless_tls.stop().await;
    tcp_echo_vless_ws.stop().await;
    tcp_echo_trojan_ws.stop().await;
    udp_task_1.abort();
    udp_task_2.abort();
}
