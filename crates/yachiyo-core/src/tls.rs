// SPDX-License-Identifier: AGPL-3.0-only

//! Unified TLS client configuration enforcing Project Yachiyo's modern cryptography baseline
//! (`docs/PROJECT.md` §2.10 & `D11`):
//! - **Default**: TLS 1.3 only (`TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256`,
//!   `TLS13_CHACHA20_POLY1305_SHA256`).
//! - **Explicit opt-in (`allow_tls12: true`)**: additionally allows modern ECDHE + AEAD TLS 1.2
//!   suites only (`AES-256-GCM`, `AES-128-GCM`, `CHACHA20-POLY1305`).
//! - **Zero weak ciphers**: unconditionally disallows SSLv3, TLS 1.0, TLS 1.1, static RSA key
//!   exchange, RC4, 3DES, AES-CBC, and MD5/SHA-1 signatures.

use std::sync::Arc;

use rustls::SupportedCipherSuite;
use rustls::crypto::CryptoProvider;
use rustls::crypto::ring::cipher_suite as ring_suites;
use rustls::crypto::ring::kx_group as ring_kx;
use rustls::pki_types::CertificateDer;

use crate::pq;
use crate::trojan::SkipServerVerification;

/// Builds a hardened `rustls::crypto::CryptoProvider` containing only modern AEAD cipher suites
/// and prioritizing pure-Rust post-quantum hybrid key exchange (`X25519MLKEM768`).
///
/// - When `allow_tls12` is `false` (default): only TLS 1.3 AEAD suites are enabled.
/// - When `allow_tls12` is `true`: modern ECDHE + AEAD TLS 1.2 suites are also enabled.
pub fn modern_crypto_provider(allow_tls12: bool) -> Arc<CryptoProvider> {
    // Per ADR-003 (pure AGPL-3.0-only without OpenSSL/aws-lc-sys linking exceptions),
    // we intentionally build on `ring` (`Apache-2.0 AND ISC`) and augment it with our
    // pure-Rust `X25519MLKEM768` post-quantum key exchange group.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        pq::X25519MLKEM768,
        ring_kx::X25519,
        ring_kx::SECP256R1,
        ring_kx::SECP384R1,
    ];
    let mut suites: Vec<SupportedCipherSuite> = vec![
        ring_suites::TLS13_AES_256_GCM_SHA384,
        ring_suites::TLS13_AES_128_GCM_SHA256,
        ring_suites::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    if allow_tls12 {
        suites.extend_from_slice(&[
            ring_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            ring_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ring_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ring_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ring_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ring_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ]);
    }
    provider.cipher_suites = suites;
    Arc::new(provider)
}

/// Constructs a hardened `rustls::ClientConfig` using Yachiyo's TLS 1.3-first baseline.
///
/// - Defaults to TLS 1.3 only when `allow_tls12 == false`.
/// - Enables strict WebPKI root validation (plus optional `custom_ca_certs`) unless
///   `skip_cert_verify == true` is explicitly requested.
pub fn build_tls_client_config_with_options(
    alpn: &[String],
    skip_cert_verify: bool,
    allow_tls12: bool,
    custom_ca_certs: &[CertificateDer<'static>],
) -> Result<Arc<rustls::ClientConfig>, std::io::Error> {
    let provider = modern_crypto_provider(allow_tls12);
    let versions: &[&rustls::SupportedProtocolVersion] = if allow_tls12 {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };

    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;

    let mut root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in custom_ca_certs {
        root_store.add(cert.clone()).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid CA certificate: {e}"),
            )
        })?;
    }

    let mut config = if skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification::new(provider)))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }

    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_provider_enables_only_tls13_aead_suites() {
        let p = modern_crypto_provider(false);
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(p.kx_groups[1].name(), rustls::NamedGroup::X25519);
        assert_eq!(p.cipher_suites.len(), 3);
        for suite in &p.cipher_suites {
            assert_eq!(
                suite.version(),
                &rustls::version::TLS13,
                "default provider must only expose TLS 1.3 suites"
            );
        }
    }

    #[test]
    fn test_allow_tls12_provider_restricts_to_ecdhe_aead_only() {
        let p = modern_crypto_provider(true);
        assert_eq!(p.cipher_suites.len(), 9);
        for suite in &p.cipher_suites {
            let name = format!("{:?}", suite.suite());
            assert!(
                !name.contains("CBC")
                    && !name.contains("RC4")
                    && !name.contains("3DES")
                    && !name.contains("SHA1"),
                "weak cipher suite must never be enabled: {name}"
            );
            if suite.version() == &rustls::version::TLS12 {
                assert!(
                    name.contains("ECDHE") && (name.contains("GCM") || name.contains("POLY1305")),
                    "TLS 1.2 suite must use ECDHE + AEAD: {name}"
                );
            }
        }
    }

    #[test]
    fn test_build_tls_client_config_sets_alpn_cleanly() {
        let cfg = build_tls_client_config_with_options(
            &["h2".to_string(), "http/1.1".to_string()],
            false,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(
            cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }
}
