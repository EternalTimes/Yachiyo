// SPDX-License-Identifier: AGPL-3.0-only

//! Tier 16 E2E Tests: Rule-Set Providers (File + HTTPS), Composite Rules (`AND`/`OR`/`NOT`),
//! IPC Runtime Selector Switching (`yachiyo select`), and Mihomo Config Translation (`yachiyo import-mihomo`).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio_rustls::TlsAcceptor;

use yachiyo_core::{encode_base64, modern_crypto_provider};
use yachiyo_e2e::client::read_http_response;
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
        let path = base.join(format!("yt16_{short}_{pid}_{id}"));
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

async fn http_connect_status(proxy_addr: SocketAddr, authority: &str) -> u16 {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let (status, _, _) = read_http_response(&mut s).await.unwrap();
        status
    })
    .await
    .expect("HTTP CONNECT timed out")
}

// ============================================================================
// Minimal Pure-Rust Ephemeral ECDSA P-256 HTTPS Server for Rule-Provider Fetch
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

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = encode_base64(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

fn generate_ca_and_leaf(san_ip_v4: [u8; 4]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let rng = SystemRandom::new();
    let ca_p8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let ca_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_p8.as_ref(), &rng).unwrap();
    let leaf_p8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let leaf_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_p8.as_ref(), &rng).unwrap();

    let sig_alg = der_seq(&[der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
    )]);
    let validity = der_seq(&[
        der_tlv(0x17, b"250101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ]);
    let ca_dn = der_seq(&[der_set(&[der_seq(&[
        der_tlv(0x06, &[0x55, 0x04, 0x03]),
        der_tlv(0x0C, b"Tier16 Root CA"),
    ])])]);
    let leaf_dn = der_seq(&[der_set(&[der_seq(&[
        der_tlv(0x06, &[0x55, 0x04, 0x03]),
        der_tlv(0x0C, b"127.0.0.1"),
    ])])]);
    let spki = |pub_b: &[u8]| {
        der_seq(&[
            der_seq(&[
                der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
                der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
            ]),
            der_bit_string(0, pub_b),
        ])
    };
    let ext = |oid: &[u8], crit: bool, val: &[u8]| {
        let mut f = vec![der_tlv(0x06, oid)];
        if crit {
            f.push(der_tlv(0x01, &[0xFF]));
        }
        f.push(der_tlv(0x04, val));
        der_seq(&f)
    };

    let ca_exts = der_tlv(
        0xA3,
        &der_seq(&[
            ext(
                &[0x55, 0x1D, 0x13],
                true,
                &der_seq(&[der_tlv(0x01, &[0xFF])]),
            ),
            ext(&[0x55, 0x1D, 0x0F], true, &der_bit_string(2, &[0x04])),
        ]),
    );
    let ca_tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        der_tlv(0x02, &[0x01]),
        sig_alg.clone(),
        ca_dn.clone(),
        validity.clone(),
        ca_dn.clone(),
        spki(ca_kp.public_key().as_ref()),
        ca_exts,
    ]);
    let ca_sig = ca_kp.sign(&rng, &ca_tbs).unwrap();
    let ca_der = der_seq(&[ca_tbs, sig_alg.clone(), der_bit_string(0, ca_sig.as_ref())]);

    let leaf_exts = der_tlv(
        0xA3,
        &der_seq(&[
            ext(&[0x55, 0x1D, 0x13], true, &der_seq(&[])),
            ext(&[0x55, 0x1D, 0x0F], true, &der_bit_string(7, &[0x80])),
            ext(
                &[0x55, 0x1D, 0x25],
                false,
                &der_seq(&[der_tlv(
                    0x06,
                    &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
                )]),
            ),
            ext(
                &[0x55, 0x1D, 0x11],
                false,
                &der_seq(&[der_tlv(0x87, &san_ip_v4)]),
            ),
        ]),
    );
    let leaf_tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        der_tlv(0x02, &[0x02]),
        sig_alg.clone(),
        ca_dn,
        validity,
        leaf_dn,
        spki(leaf_kp.public_key().as_ref()),
        leaf_exts,
    ]);
    let leaf_sig = ca_kp.sign(&rng, &leaf_tbs).unwrap();
    let leaf_der = der_seq(&[leaf_tbs, sig_alg, der_bit_string(0, leaf_sig.as_ref())]);
    let leaf_key = ring_p256_pkcs8_to_v1_der(leaf_p8.as_ref(), leaf_kp.public_key().as_ref());
    (ca_der, leaf_der, leaf_key)
}

#[tokio::test]
async fn test_file_rule_providers_and_composite_and_or_not_routing() {
    let dir = TempTestDir::new("rs_cmp");
    let echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();

    let domain_file = dir.path().join("domains.txt");
    fs::write(
        &domain_file,
        "# domain list\n+.blocked.example.org\nexact.example.net\n",
    )
    .unwrap();

    let ip_file = dir.path().join("ips.yaml");
    fs::write(&ip_file, "payload:\n  - 198.51.100.0/24\n").unwrap();

    let classical_file = dir.path().join("classical.txt");
    fs::write(&classical_file, "DOMAIN-KEYWORD,secret-corp\n").unwrap();

    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cfg_path = dir.path().join("config.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
rule_providers:
  blocked_domains:
    type: file
    behavior: domain
    format: text
    path: "{}"
  blocked_ips:
    type: file
    behavior: ipcidr
    format: yaml
    path: "{}"
  corp_classical:
    type: file
    behavior: classical
    format: text
    path: "{}"
rules:
  - "AND,((RULE-SET,blocked_domains),(DST-PORT,8443)),REJECT"
  - "OR,((RULE-SET,blocked_ips,no-resolve),(RULE-SET,corp_classical)),REJECT"
  - "AND,((NOT,((DST-PORT,{}))),(IP-CIDR,127.0.0.1/32)),REJECT"
  - MATCH,DIRECT
"#,
        domain_file.display(),
        ip_file.display(),
        classical_file.display(),
        echo.port()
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
    .expect("yachiyo should start with rule_providers and composite rules");

    // 1. Matches AND(RULE-SET blocked_domains, DST-PORT 8443) -> REJECT (403)
    assert_eq!(
        http_connect_status(mixed_addr, "sub.blocked.example.org:8443").await,
        403
    );
    // 2. Matches OR(RULE-SET blocked_ips, ...) -> REJECT (403)
    assert_eq!(
        http_connect_status(mixed_addr, "198.51.100.42:443").await,
        403
    );
    // 3. Matches OR(..., RULE-SET corp_classical DOMAIN-KEYWORD) -> REJECT (403)
    assert_eq!(
        http_connect_status(mixed_addr, "api.secret-corp.example.com:443").await,
        403
    );
    // 4. Matches AND(NOT(DST-PORT echo.port), IP-CIDR 127.0.0.1/32) -> REJECT (403)
    assert_eq!(http_connect_status(mixed_addr, "127.0.0.1:9").await, 403);
    // 5. 127.0.0.1:<echo.port> fails NOT(DST-PORT echo.port) -> falls through to MATCH,DIRECT (200)
    assert_eq!(
        http_connect_status(mixed_addr, &format!("127.0.0.1:{}", echo.port())).await,
        200
    );

    proxy.kill().await;
    echo.stop().await;
}

#[tokio::test]
async fn test_https_rule_provider_refresh_and_failure_retention() {
    let dir = TempTestDir::new("rs_tls");
    let (ca_der, leaf_der, leaf_key) = generate_ca_and_leaf([127, 0, 0, 1]);
    let ca_pem_path = dir.path().join("ca.pem");
    fs::write(&ca_pem_path, encode_pem("CERTIFICATE", &ca_der)).unwrap();

    let server_cfg = rustls::ServerConfig::builder_with_provider(modern_crypto_provider(false))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_der), CertificateDer::from(ca_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key)),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = listener.local_addr().unwrap();

    let fail_requests = Arc::new(AtomicBool::new(false));
    let fail_clone = Arc::clone(&fail_requests);
    let server_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let fail = Arc::clone(&fail_clone);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req = [0u8; 512];
                let _ = tls.read(&mut req).await;
                let resp = if fail.load(Ordering::Relaxed) {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                } else {
                    let body = "+.dyn-blocked.example.org\n";
                    // Use static literal to keep lifetimes trivial
                    let _ = body;
                    "HTTP/1.1 200 OK\r\nContent-Length: 26\r\nConnection: close\r\n\r\n+.dyn-blocked.example.org\n"
                };
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cache_path = dir.path().join("cache.txt");
    let cfg_path = dir.path().join("config.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
rule_providers:
  remote_domains:
    type: http
    behavior: domain
    format: text
    url: "https://{https_addr}/rules.txt"
    path: "{}"
    interval_secs: 1
    timeout_secs: 5
    ca_cert: "{}"
rules:
  - RULE-SET,remote_domains,REJECT
  - MATCH,DIRECT
"#,
        cache_path.display(),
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
    .expect("yachiyo should start with HTTPS rule_provider");

    // Wait briefly for initial HTTPS refresh to populate the rule-provider
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if http_connect_status(mixed_addr, "sub.dyn-blocked.example.org:443").await == 403 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "HTTPS rule-provider did not load within 5s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Flip HTTPS server to HTTP 500 and wait > 1s refresh interval; snapshot MUST be retained!
    fail_requests.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(
        http_connect_status(mixed_addr, "sub.dyn-blocked.example.org:443").await,
        403,
        "failed HTTPS refresh must preserve previous compiled rule-provider snapshot"
    );
    assert!(cache_path.is_file(), "local cache file should be persisted");

    proxy.kill().await;
    server_task.abort();
}

#[tokio::test]
async fn test_ipc_runtime_selector_switch_and_error_handling() {
    let dir = TempTestDir::new("ipc_sl");
    let bin = yachiyo_e2e::proxy::find_yachiyo_binary().expect("yachiyo binary should exist");
    let echo = EchoServer::bind_ipv4(EchoMode::BidirectionalEcho)
        .await
        .unwrap();

    let mixed_addr = ProxyProcess::get_available_addr();
    let ipc_sock = dir.path().join("yachiyo.sock");
    let cfg_path = dir.path().join("config.yaml");
    let yaml = format!(
        r#"
schema_version: 1
listeners:
  mixed: {mixed_addr}
outbounds:
  proxy:
    type: selector
    outbounds:
      - REJECT
      - DIRECT
    selected: REJECT
rules:
  - MATCH,proxy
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
    .expect("yachiyo should start with selector group");

    let target_auth = format!("127.0.0.1:{}", echo.port());
    // 1. Initially REJECT -> 403
    assert_eq!(http_connect_status(mixed_addr, &target_auth).await, 403);

    // 2. Switch selector group `proxy` -> `DIRECT` via CLI IPC `yachiyo select`
    let out = Command::new(&bin)
        .args([
            "select",
            "proxy",
            "DIRECT",
            "--ipc-path",
            ipc_sock.to_str().unwrap(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "yachiyo select proxy DIRECT failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(r#""ok":true"#));
    assert!(stdout.contains(r#""selected":"DIRECT""#));

    // 3. Subsequent connection immediately succeeds through DIRECT (200)
    assert_eq!(http_connect_status(mixed_addr, &target_auth).await, 200);

    // 4. `yachiyo nodes --json` reflects the updated selection
    let nodes_out = Command::new(&bin)
        .args(["nodes", "--ipc-path", ipc_sock.to_str().unwrap(), "--json"])
        .output()
        .await
        .unwrap();
    assert!(nodes_out.status.success());
    assert!(String::from_utf8_lossy(&nodes_out.stdout).contains(r#""selected":"DIRECT""#));

    // 5. Invalid candidate & unknown group return non-zero exit code
    let bad_cand = Command::new(&bin)
        .args([
            "select",
            "proxy",
            "nonexistent",
            "--ipc-path",
            ipc_sock.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(!bad_cand.status.success());

    let bad_grp = Command::new(&bin)
        .args([
            "select",
            "no_such_group",
            "DIRECT",
            "--ipc-path",
            ipc_sock.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(!bad_grp.status.success());

    proxy.kill().await;
    echo.stop().await;
}

#[tokio::test]
async fn test_cli_import_mihomo_end_to_end_and_check_translated_output() {
    let dir = TempTestDir::new("mihomo");
    let bin = yachiyo_e2e::proxy::find_yachiyo_binary().expect("yachiyo binary should exist");

    let in_path = dir.path().join("clash_meta.yaml");
    let out_path = dir.path().join("yachiyo_native.yaml");
    let dummy_secret = "MDEyMzQ1Njc4OUFCQ0RFRg==";
    let dummy_uuid = "44444444-5555-6666-7777-888888888888";

    fs::write(
        &in_path,
        format!(
            r#"
mixed-port: 19484
allow-lan: false
tun:
  enable: true
proxies:
  - name: "Node A"
    type: ss
    server: 192.0.2.1
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: {dummy_secret}
  - name: "Node B"
    type: vless
    server: 192.0.2.2
    port: 443
    uuid: {dummy_uuid}
    servername: decoy.example.org
    reality-opts:
      public-key: ZS1nOeOl-AJmaI7XMj2z_65hHi8uNLvkvHAWaHkP7HM
      short-id: 01234567
  - name: "Bad Cipher"
    type: ss
    server: 192.0.2.3
    port: 8388
    cipher: rc4-md5
    password: weak
proxy-groups:
  - name: "Main Proxy"
    type: select
    proxies:
      - "Node A"
      - "Node B"
      - DIRECT
rules:
  - DOMAIN-SUFFIX,example.org,Main Proxy
  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,DIRECT
"#
        ),
    )
    .unwrap();

    // 1. Run `yachiyo import-mihomo <in> -o <out> --json`
    let imp = Command::new(&bin)
        .args([
            "import-mihomo",
            in_path.to_str().unwrap(),
            "-o",
            out_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        imp.status.success(),
        "import-mihomo failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );
    let report_json = String::from_utf8_lossy(&imp.stdout);
    assert!(report_json.contains(r#""converted_proxies":2"#));
    assert!(report_json.contains(r#""converted_groups":1"#));
    assert!(report_json.contains(r#""path":"tun""#));
    assert!(report_json.contains("Bad Cipher"));
    assert!(report_json.contains("GEOIP"));
    assert!(!report_json.contains(dummy_secret));
    assert!(!report_json.contains(dummy_uuid));

    // 2. Verify translated output passes `yachiyo --config <out> --check`
    let chk = Command::new(&bin)
        .args(["--config", out_path.to_str().unwrap(), "--check"])
        .output()
        .await
        .unwrap();
    assert!(
        chk.status.success(),
        "translated YAML failed --check: {}",
        String::from_utf8_lossy(&chk.stderr)
    );
}
