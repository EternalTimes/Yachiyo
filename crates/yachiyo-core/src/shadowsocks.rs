// SPDX-License-Identifier: AGPL-3.0-only

//! Shadowsocks AEAD (SIP004/SIP007) and AEAD-2022 (SIP022) outbound support for TCP and UDP.
//!
//! Enforces Project Yachiyo's zero-weak-cipher policy (`docs/PROJECT.md` §2.10):
//! - **Supported**: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`,
//!   `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`.
//! - **Rejected**: all legacy stream ciphers (`rc4*`, `aes-*-cfb`, `aes-*-ctr`, `bf-cfb`,
//!   `chacha20`, `none`, `plain`, etc.).

use std::fmt;
use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as AesKeyInit};
use aes::{Aes128, Aes256};
use chacha20poly1305::aead::Aead as RustCryptoAead;
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::address::TargetAddr;
use crate::forward::OutboundStream;
use crate::outbound::DirectDialer;
use crate::resolver::{ResolvePurpose, Resolver};
use crate::udp::{decode_wire_target, encode_wire_target, resolve_udp_target_with_resolver};

const AEAD_TAG_LEN: usize = 16;
const AEAD_MAX_CHUNK_LEN: usize = 0x3FFF;
const SIP022_HEADER_TYPE_CLIENT: u8 = 0;
const SIP022_HEADER_TYPE_SERVER: u8 = 1;
const SIP022_MAX_TIMESTAMP_SKEW_SECS: u64 = 30;
const SIP022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const SIP022_CLIENT_PADDING_LEN: usize = 16;

/// Allowed modern AEAD / AEAD-2022 Shadowsocks cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShadowsocksCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    Blake3Aes128Gcm2022,
    Blake3Aes256Gcm2022,
    Blake3ChaCha20Poly13052022,
}

impl ShadowsocksCipher {
    /// Returns the canonical cipher identifier string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::Blake3Aes128Gcm2022 => "2022-blake3-aes-128-gcm",
            Self::Blake3Aes256Gcm2022 => "2022-blake3-aes-256-gcm",
            Self::Blake3ChaCha20Poly13052022 => "2022-blake3-chacha20-poly1305",
        }
    }

    /// Key and salt length in bytes.
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm2022 => 16,
            Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305
            | Self::Blake3Aes256Gcm2022
            | Self::Blake3ChaCha20Poly13052022 => 32,
        }
    }

    /// Whether this cipher uses the Shadowsocks 2022 (SIP022) protocol framing.
    pub fn is_aead_2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm2022
                | Self::Blake3Aes256Gcm2022
                | Self::Blake3ChaCha20Poly13052022
        )
    }

    fn ring_algorithm(self) -> &'static Algorithm {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm2022 => &AES_128_GCM,
            Self::Aes256Gcm | Self::Blake3Aes256Gcm2022 => &AES_256_GCM,
            Self::ChaCha20IetfPoly1305 | Self::Blake3ChaCha20Poly13052022 => &CHACHA20_POLY1305,
        }
    }
}

impl fmt::Display for ShadowsocksCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ShadowsocksCipher {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm2022),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm2022),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly13052022),
            other => Err(format!(
                "unsupported or weak Shadowsocks cipher '{other}' (only AEAD / AEAD-2022 suites are permitted)"
            )),
        }
    }
}

/// Validated Shadowsocks outbound configuration (`type: shadowsocks`).
#[derive(Clone, PartialEq, Eq)]
pub struct ShadowsocksOutboundConfig {
    pub server: TargetAddr,
    pub cipher: ShadowsocksCipher,
    /// Pre-derived master key (EVP_BytesToKey for classic AEAD, or decoded PSK for AEAD-2022).
    pub master_key: Vec<u8>,
}

impl fmt::Debug for ShadowsocksOutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksOutboundConfig")
            .field("server", &self.server)
            .field("cipher", &self.cipher)
            .field("master_key", &"[REDACTED]")
            .finish()
    }
}

impl ShadowsocksOutboundConfig {
    /// Parses and validates a Shadowsocks outbound configuration, deriving the master key.
    pub fn new(
        server: TargetAddr,
        cipher: ShadowsocksCipher,
        password: &str,
    ) -> Result<Self, String> {
        if server.port == 0 {
            return Err("server port cannot be 0".to_string());
        }
        if password.is_empty() {
            return Err("password cannot be empty".to_string());
        }
        let master_key = if cipher.is_aead_2022() {
            let psk = decode_base64_std(password.trim())
                .map_err(|e| format!("invalid base64 PSK for {cipher}: {e}"))?;
            if psk.len() != cipher.key_len() {
                return Err(format!(
                    "AEAD-2022 cipher {cipher} requires a {}-byte base64 PSK (got {} bytes)",
                    cipher.key_len(),
                    psk.len()
                ));
            }
            psk
        } else {
            evp_bytes_to_key_md5(password.as_bytes(), cipher.key_len())
        };
        Ok(Self {
            server,
            cipher,
            master_key,
        })
    }
}

// ============================================================================
// Pure-Rust Base64 Decode, RFC 1321 MD5 (EVP_BytesToKey), HKDF-SHA1, BLAKE3 KDF
// ============================================================================

fn decode_base64_std(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if cleaned.is_empty() || cleaned.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == cleaned.len();
        let a = val(chunk[0]).ok_or("invalid base64 char")?;
        let b = val(chunk[1]).ok_or("invalid base64 char")?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("invalid base64 padding".to_string());
            }
            break;
        }
        let c = val(chunk[2]).ok_or("invalid base64 char")?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding".to_string());
            }
            break;
        }
        let d = val(chunk[3]).ok_or("invalid base64 char")?;
        out.push((c << 6) | d);
    }
    Ok(out)
}

/// Pure-Rust RFC 1321 MD5 used exclusively for legacy Shadowsocks SIP004 `EVP_BytesToKey`.
fn md5_digest(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn evp_bytes_to_key_md5(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut buf = Vec::with_capacity(16 + password.len());
        if let Some(p) = prev {
            buf.extend_from_slice(&p);
        }
        buf.extend_from_slice(password);
        let digest = md5_digest(&buf);
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

fn hkdf_sha1_ss_subkey(master_key: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    let prk_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = hmac::sign(&prk_key, master_key);

    let expand_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, prk.as_ref());
    let mut okm = Vec::with_capacity(out_len + 20);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut ctx = hmac::Context::with_key(&expand_key);
        ctx.update(&prev);
        ctx.update(b"ss-subkey");
        ctx.update(&[counter]);
        let t = ctx.sign();
        prev = t.as_ref().to_vec();
        okm.extend_from_slice(&prev);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(out_len);
    okm
}

fn derive_session_subkey(cipher: ShadowsocksCipher, master_key: &[u8], salt: &[u8]) -> Vec<u8> {
    if cipher.is_aead_2022() {
        let mut key_material = Vec::with_capacity(master_key.len() + salt.len());
        key_material.extend_from_slice(master_key);
        key_material.extend_from_slice(salt);
        let derived = blake3::derive_key(SIP022_SUBKEY_CONTEXT, &key_material);
        derived[..cipher.key_len()].to_vec()
    } else {
        hkdf_sha1_ss_subkey(master_key, salt, cipher.key_len())
    }
}

fn make_aead_key(cipher: ShadowsocksCipher, raw_key: &[u8]) -> Result<LessSafeKey, Error> {
    let unbound = UnboundKey::new(cipher.ring_algorithm(), raw_key).map_err(|_| {
        Error::new(
            ErrorKind::InvalidInput,
            "invalid Shadowsocks AEAD key length",
        )
    })?;
    Ok(LessSafeKey::new(unbound))
}

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    let rng = SystemRandom::new();
    rng.fill(buf)
        .map_err(|_| Error::other("system CSPRNG failure in Shadowsocks"))
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Default)]
struct CounterNonce {
    bytes: [u8; 12],
}

impl CounterNonce {
    fn next_nonce(&mut self) -> Nonce {
        let current = self.bytes;
        // Increment 96-bit little-endian counter
        for b in &mut self.bytes {
            let (next, overflow) = b.overflowing_add(1);
            *b = next;
            if !overflow {
                break;
            }
        }
        Nonce::assume_unique_for_key(current)
    }
}

fn seal_in_place(key: &LessSafeKey, nonce: Nonce, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
    buf.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
        .map_err(|_| Error::other("Shadowsocks AEAD encryption failed"))?;
    Ok(buf)
}

fn open_in_place(key: &LessSafeKey, nonce: Nonce, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "Shadowsocks AEAD ciphertext shorter than 16-byte tag",
        ));
    }
    let mut buf = ciphertext.to_vec();
    let plain_len = key
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| {
            Error::new(
                ErrorKind::InvalidData,
                "Shadowsocks AEAD authentication tag verification failed",
            )
        })?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

fn aes_ecb_encrypt_block(cipher: ShadowsocksCipher, psk: &[u8], block: &[u8; 16]) -> [u8; 16] {
    let mut out = *block;
    match cipher {
        ShadowsocksCipher::Blake3Aes128Gcm2022 => {
            let enc = Aes128::new_from_slice(psk).expect("validated 16-byte PSK");
            enc.encrypt_block((&mut out).into());
        }
        ShadowsocksCipher::Blake3Aes256Gcm2022 => {
            let enc = Aes256::new_from_slice(psk).expect("validated 32-byte PSK");
            enc.encrypt_block((&mut out).into());
        }
        _ => unreachable!("AES-ECB header encryption is only used by SIP022 AES-GCM ciphers"),
    }
    out
}

fn aes_ecb_decrypt_block(cipher: ShadowsocksCipher, psk: &[u8], block: &[u8; 16]) -> [u8; 16] {
    let mut out = *block;
    match cipher {
        ShadowsocksCipher::Blake3Aes128Gcm2022 => {
            let dec = Aes128::new_from_slice(psk).expect("validated 16-byte PSK");
            dec.decrypt_block((&mut out).into());
        }
        ShadowsocksCipher::Blake3Aes256Gcm2022 => {
            let dec = Aes256::new_from_slice(psk).expect("validated 32-byte PSK");
            dec.decrypt_block((&mut out).into());
        }
        _ => unreachable!("AES-ECB header decryption is only used by SIP022 AES-GCM ciphers"),
    }
    out
}

// ============================================================================
// TCP AEAD / AEAD-2022 Stream
// ============================================================================

enum ReadState {
    ReadingSalt {
        buf: Vec<u8>,
        pos: usize,
    },
    ReadingSip022FixedHeader {
        key: LessSafeKey,
        nonce: CounterNonce,
        buf: Vec<u8>,
        pos: usize,
    },
    ReadingSip022InitialPayload {
        key: LessSafeKey,
        nonce: CounterNonce,
        buf: Vec<u8>,
        pos: usize,
    },
    ReadingChunkLen {
        key: LessSafeKey,
        nonce: CounterNonce,
        buf: [u8; 2 + AEAD_TAG_LEN],
        pos: usize,
    },
    ReadingChunkPayload {
        key: LessSafeKey,
        nonce: CounterNonce,
        buf: Vec<u8>,
        pos: usize,
    },
    Eof,
}

/// Async TCP stream implementing Shadowsocks AEAD and AEAD-2022 framing.
pub struct ShadowsocksStream {
    inner: TcpStream,
    cipher: ShadowsocksCipher,
    master_key: Vec<u8>,
    client_salt: Vec<u8>,
    // Write path
    write_key: LessSafeKey,
    write_nonce: CounterNonce,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_plain_len: usize,
    // Read path
    read_state: ReadState,
    plain_buf: Vec<u8>,
    plain_pos: usize,
}

impl ShadowsocksStream {
    async fn establish(
        mut inner: TcpStream,
        cfg: &ShadowsocksOutboundConfig,
        target: &TargetAddr,
        deadline: Instant,
    ) -> Result<Self, Error> {
        let salt_len = cfg.cipher.key_len();
        let mut client_salt = vec![0u8; salt_len];
        fill_random(&mut client_salt)?;

        let subkey = derive_session_subkey(cfg.cipher, &cfg.master_key, &client_salt);
        let write_key = make_aead_key(cfg.cipher, &subkey)?;
        let mut write_nonce = CounterNonce::default();

        let mut wire_target = Vec::new();
        encode_wire_target(&mut wire_target, target)
            .map_err(|e| Error::new(ErrorKind::InvalidInput, e.to_string()))?;

        let mut initial_wire = Vec::with_capacity(salt_len + wire_target.len() + 96);
        initial_wire.extend_from_slice(&client_salt);

        if cfg.cipher.is_aead_2022() {
            let mut padding = [0u8; SIP022_CLIENT_PADDING_LEN];
            fill_random(&mut padding)?;
            let mut var_header =
                Vec::with_capacity(wire_target.len() + 2 + SIP022_CLIENT_PADDING_LEN);
            var_header.extend_from_slice(&wire_target);
            var_header.extend_from_slice(&(SIP022_CLIENT_PADDING_LEN as u16).to_be_bytes());
            var_header.extend_from_slice(&padding);

            let mut fixed_header = [0u8; 11];
            fixed_header[0] = SIP022_HEADER_TYPE_CLIENT;
            fixed_header[1..9].copy_from_slice(&unix_timestamp_secs().to_be_bytes());
            fixed_header[9..11].copy_from_slice(&(var_header.len() as u16).to_be_bytes());

            let enc_fixed = seal_in_place(&write_key, write_nonce.next_nonce(), &fixed_header)?;
            let enc_var = seal_in_place(&write_key, write_nonce.next_nonce(), &var_header)?;
            initial_wire.extend_from_slice(&enc_fixed);
            initial_wire.extend_from_slice(&enc_var);
        } else {
            let len_bytes = (wire_target.len() as u16).to_be_bytes();
            let enc_len = seal_in_place(&write_key, write_nonce.next_nonce(), &len_bytes)?;
            let enc_addr = seal_in_place(&write_key, write_nonce.next_nonce(), &wire_target)?;
            initial_wire.extend_from_slice(&enc_len);
            initial_wire.extend_from_slice(&enc_addr);
        }

        tokio::time::timeout_at(deadline, inner.write_all(&initial_wire))
            .await
            .map_err(|_| {
                Error::new(ErrorKind::TimedOut, "timed out sending Shadowsocks header")
            })??;
        tokio::time::timeout_at(deadline, inner.flush())
            .await
            .map_err(|_| {
                Error::new(ErrorKind::TimedOut, "timed out flushing Shadowsocks header")
            })??;

        Ok(Self {
            inner,
            cipher: cfg.cipher,
            master_key: cfg.master_key.clone(),
            client_salt,
            write_key,
            write_nonce,
            write_buf: Vec::new(),
            write_pos: 0,
            pending_plain_len: 0,
            read_state: ReadState::ReadingSalt {
                buf: vec![0u8; salt_len],
                pos: 0,
            },
            plain_buf: Vec::new(),
            plain_pos: 0,
        })
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        while self.write_pos < self.write_buf.len() {
            let n =
                match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(Error::new(
                            ErrorKind::WriteZero,
                            "failed to write encrypted Shadowsocks frame",
                        )));
                    }
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

fn poll_fill_exact(
    inner: &mut TcpStream,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    pos: &mut usize,
    allow_clean_eof_at_zero: bool,
) -> Poll<Result<bool, Error>> {
    while *pos < buf.len() {
        let mut rb = ReadBuf::new(&mut buf[*pos..]);
        match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    if *pos == 0 && allow_clean_eof_at_zero {
                        return Poll::Ready(Ok(false)); // clean EOF
                    }
                    return Poll::Ready(Err(Error::new(
                        ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading Shadowsocks AEAD frame",
                    )));
                }
                *pos += n;
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(true))
}

impl AsyncRead for ShadowsocksStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), Error>> {
        let this = self.get_mut();

        loop {
            if this.plain_pos < this.plain_buf.len() {
                let available = &this.plain_buf[this.plain_pos..];
                let to_copy = available.len().min(buf.remaining());
                buf.put_slice(&available[..to_copy]);
                this.plain_pos += to_copy;
                if this.plain_pos == this.plain_buf.len() {
                    this.plain_buf.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match &mut this.read_state {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::ReadingSalt { buf: salt_buf, pos } => {
                    match poll_fill_exact(&mut this.inner, cx, salt_buf, pos, true) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.read_state = ReadState::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {}
                    }
                    let subkey = derive_session_subkey(this.cipher, &this.master_key, salt_buf);
                    let key = match make_aead_key(this.cipher, &subkey) {
                        Ok(k) => k,
                        Err(e) => return Poll::Ready(Err(e)),
                    };
                    let nonce = CounterNonce::default();
                    if this.cipher.is_aead_2022() {
                        let fixed_len = 1 + 8 + this.cipher.key_len() + 2 + AEAD_TAG_LEN;
                        this.read_state = ReadState::ReadingSip022FixedHeader {
                            key,
                            nonce,
                            buf: vec![0u8; fixed_len],
                            pos: 0,
                        };
                    } else {
                        this.read_state = ReadState::ReadingChunkLen {
                            key,
                            nonce,
                            buf: [0u8; 2 + AEAD_TAG_LEN],
                            pos: 0,
                        };
                    }
                }
                ReadState::ReadingSip022FixedHeader {
                    key,
                    nonce,
                    buf: hdr_buf,
                    pos,
                } => {
                    match poll_fill_exact(&mut this.inner, cx, hdr_buf, pos, false) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(_)) => {}
                    }
                    let plain = match open_in_place(key, nonce.next_nonce(), hdr_buf) {
                        Ok(p) => p,
                        Err(e) => return Poll::Ready(Err(e)),
                    };
                    let salt_len = this.cipher.key_len();
                    if plain.len() != 11 + salt_len || plain[0] != SIP022_HEADER_TYPE_SERVER {
                        return Poll::Ready(Err(Error::new(
                            ErrorKind::InvalidData,
                            "invalid Shadowsocks 2022 server response header type",
                        )));
                    }
                    let srv_ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                    let now_ts = unix_timestamp_secs();
                    if now_ts.abs_diff(srv_ts) > SIP022_MAX_TIMESTAMP_SKEW_SECS {
                        return Poll::Ready(Err(Error::new(
                            ErrorKind::InvalidData,
                            "Shadowsocks 2022 server timestamp outside allowed 30s skew",
                        )));
                    }
                    if &plain[9..9 + salt_len] != this.client_salt.as_slice() {
                        return Poll::Ready(Err(Error::new(
                            ErrorKind::InvalidData,
                            "Shadowsocks 2022 response request_salt mismatch",
                        )));
                    }
                    let init_len =
                        u16::from_be_bytes([plain[9 + salt_len], plain[10 + salt_len]]) as usize;

                    let prev_state = std::mem::replace(&mut this.read_state, ReadState::Eof);
                    let (key, nonce) = match prev_state {
                        ReadState::ReadingSip022FixedHeader { key, nonce, .. } => (key, nonce),
                        _ => unreachable!(),
                    };
                    if init_len > 0 {
                        this.read_state = ReadState::ReadingSip022InitialPayload {
                            key,
                            nonce,
                            buf: vec![0u8; init_len + AEAD_TAG_LEN],
                            pos: 0,
                        };
                    } else {
                        this.read_state = ReadState::ReadingChunkLen {
                            key,
                            nonce,
                            buf: [0u8; 2 + AEAD_TAG_LEN],
                            pos: 0,
                        };
                    }
                }
                ReadState::ReadingSip022InitialPayload {
                    key,
                    nonce,
                    buf: payload_buf,
                    pos,
                } => {
                    match poll_fill_exact(&mut this.inner, cx, payload_buf, pos, false) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(_)) => {}
                    }
                    let plain = match open_in_place(key, nonce.next_nonce(), payload_buf) {
                        Ok(p) => p,
                        Err(e) => return Poll::Ready(Err(e)),
                    };
                    let prev_state = std::mem::replace(&mut this.read_state, ReadState::Eof);
                    let (key, nonce) = match prev_state {
                        ReadState::ReadingSip022InitialPayload { key, nonce, .. } => (key, nonce),
                        _ => unreachable!(),
                    };
                    this.read_state = ReadState::ReadingChunkLen {
                        key,
                        nonce,
                        buf: [0u8; 2 + AEAD_TAG_LEN],
                        pos: 0,
                    };
                    this.plain_buf = plain;
                    this.plain_pos = 0;
                }
                ReadState::ReadingChunkLen {
                    key,
                    nonce,
                    buf: len_buf,
                    pos,
                } => {
                    match poll_fill_exact(&mut this.inner, cx, len_buf, pos, true) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.read_state = ReadState::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {}
                    }
                    let plain_len_bytes = match open_in_place(key, nonce.next_nonce(), len_buf) {
                        Ok(p) => p,
                        Err(e) => return Poll::Ready(Err(e)),
                    };
                    let chunk_len =
                        u16::from_be_bytes([plain_len_bytes[0], plain_len_bytes[1]]) as usize;
                    if chunk_len == 0
                        || (!this.cipher.is_aead_2022() && chunk_len > AEAD_MAX_CHUNK_LEN)
                    {
                        return Poll::Ready(Err(Error::new(
                            ErrorKind::InvalidData,
                            format!("invalid Shadowsocks AEAD chunk length: {chunk_len}"),
                        )));
                    }
                    let prev_state = std::mem::replace(&mut this.read_state, ReadState::Eof);
                    let (key, nonce) = match prev_state {
                        ReadState::ReadingChunkLen { key, nonce, .. } => (key, nonce),
                        _ => unreachable!(),
                    };
                    this.read_state = ReadState::ReadingChunkPayload {
                        key,
                        nonce,
                        buf: vec![0u8; chunk_len + AEAD_TAG_LEN],
                        pos: 0,
                    };
                }
                ReadState::ReadingChunkPayload {
                    key,
                    nonce,
                    buf: payload_buf,
                    pos,
                } => {
                    match poll_fill_exact(&mut this.inner, cx, payload_buf, pos, false) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(_)) => {}
                    }
                    let plain = match open_in_place(key, nonce.next_nonce(), payload_buf) {
                        Ok(p) => p,
                        Err(e) => return Poll::Ready(Err(e)),
                    };
                    let prev_state = std::mem::replace(&mut this.read_state, ReadState::Eof);
                    let (key, nonce) = match prev_state {
                        ReadState::ReadingChunkPayload { key, nonce, .. } => (key, nonce),
                        _ => unreachable!(),
                    };
                    this.read_state = ReadState::ReadingChunkLen {
                        key,
                        nonce,
                        buf: [0u8; 2 + AEAD_TAG_LEN],
                        pos: 0,
                    };
                    this.plain_buf = plain;
                    this.plain_pos = 0;
                }
            }
        }
    }
}

impl AsyncWrite for ShadowsocksStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Error>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.pending_plain_len == 0 {
            let to_send = buf.len().min(AEAD_MAX_CHUNK_LEN);
            let len_bytes = (to_send as u16).to_be_bytes();
            let enc_len =
                seal_in_place(&this.write_key, this.write_nonce.next_nonce(), &len_bytes)?;
            let enc_payload = seal_in_place(
                &this.write_key,
                this.write_nonce.next_nonce(),
                &buf[..to_send],
            )?;

            this.write_buf.clear();
            this.write_buf.reserve(enc_len.len() + enc_payload.len());
            this.write_buf.extend_from_slice(&enc_len);
            this.write_buf.extend_from_slice(&enc_payload);
            this.write_pos = 0;
            this.pending_plain_len = to_send;
        }

        if this.poll_flush_write_buf(cx)?.is_pending() {
            return Poll::Pending;
        }
        let sent = this.pending_plain_len;
        this.pending_plain_len = 0;
        Poll::Ready(Ok(sent))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let this = self.get_mut();
        if this.poll_flush_write_buf(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let this = self.get_mut();
        if this.poll_flush_write_buf(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// UDP AEAD / AEAD-2022 Datagram Codec & Session
// ============================================================================

/// Encodes a single outbound Shadowsocks UDP datagram (classic AEAD or SIP022 AEAD-2022).
pub fn encode_shadowsocks_udp_packet(
    cfg: &ShadowsocksOutboundConfig,
    target: &TargetAddr,
    payload: &[u8],
    client_session_id: u64,
    packet_id: u64,
) -> Result<Vec<u8>, Error> {
    let mut wire_target = Vec::new();
    encode_wire_target(&mut wire_target, target)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e.to_string()))?;

    match cfg.cipher {
        ShadowsocksCipher::Aes128Gcm
        | ShadowsocksCipher::Aes256Gcm
        | ShadowsocksCipher::ChaCha20IetfPoly1305 => {
            let mut salt = vec![0u8; cfg.cipher.key_len()];
            fill_random(&mut salt)?;
            let subkey = derive_session_subkey(cfg.cipher, &cfg.master_key, &salt);
            let key = make_aead_key(cfg.cipher, &subkey)?;
            let mut plain = Vec::with_capacity(wire_target.len() + payload.len());
            plain.extend_from_slice(&wire_target);
            plain.extend_from_slice(payload);
            let ct = seal_in_place(&key, Nonce::assume_unique_for_key([0u8; 12]), &plain)?;
            let mut out = Vec::with_capacity(salt.len() + ct.len());
            out.extend_from_slice(&salt);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        ShadowsocksCipher::Blake3Aes128Gcm2022 | ShadowsocksCipher::Blake3Aes256Gcm2022 => {
            let mut sep = [0u8; 16];
            sep[0..8].copy_from_slice(&client_session_id.to_be_bytes());
            sep[8..16].copy_from_slice(&packet_id.to_be_bytes());
            let enc_sep = aes_ecb_encrypt_block(cfg.cipher, &cfg.master_key, &sep);

            let subkey = derive_session_subkey(cfg.cipher, &cfg.master_key, &sep[0..8]);
            let key = make_aead_key(cfg.cipher, &subkey)?;
            let nonce_bytes: [u8; 12] = sep[4..16].try_into().unwrap();

            let mut body = Vec::with_capacity(11 + wire_target.len() + payload.len());
            body.push(SIP022_HEADER_TYPE_CLIENT);
            body.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
            body.extend_from_slice(&wire_target);
            body.extend_from_slice(payload);

            let ct = seal_in_place(&key, Nonce::assume_unique_for_key(nonce_bytes), &body)?;
            let mut out = Vec::with_capacity(16 + ct.len());
            out.extend_from_slice(&enc_sep);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        ShadowsocksCipher::Blake3ChaCha20Poly13052022 => {
            let mut nonce_bytes = [0u8; 24];
            fill_random(&mut nonce_bytes)?;
            let aead = XChaCha20Poly1305::new_from_slice(&cfg.master_key)
                .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid 32-byte PSK"))?;

            let mut body = Vec::with_capacity(27 + wire_target.len() + payload.len());
            body.extend_from_slice(&client_session_id.to_be_bytes());
            body.extend_from_slice(&packet_id.to_be_bytes());
            body.push(SIP022_HEADER_TYPE_CLIENT);
            body.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
            body.extend_from_slice(&wire_target);
            body.extend_from_slice(payload);

            let nonce = XNonce::from(nonce_bytes);
            let ct = aead
                .encrypt(&nonce, body.as_ref())
                .map_err(|_| Error::other("SIP022 XChaCha20-Poly1305 UDP encrypt failed"))?;
            let mut out = Vec::with_capacity(24 + ct.len());
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&ct);
            Ok(out)
        }
    }
}

/// Decodes a single inbound Shadowsocks UDP response datagram into `(source_target, payload)`.
pub fn decode_shadowsocks_udp_packet(
    cfg: &ShadowsocksOutboundConfig,
    packet: &[u8],
    expected_client_session_id: u64,
) -> Result<(TargetAddr, Vec<u8>), Error> {
    match cfg.cipher {
        ShadowsocksCipher::Aes128Gcm
        | ShadowsocksCipher::Aes256Gcm
        | ShadowsocksCipher::ChaCha20IetfPoly1305 => {
            let salt_len = cfg.cipher.key_len();
            if packet.len() < salt_len + AEAD_TAG_LEN {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "Shadowsocks AEAD UDP packet too short",
                ));
            }
            let (salt, ct) = packet.split_at(salt_len);
            let subkey = derive_session_subkey(cfg.cipher, &cfg.master_key, salt);
            let key = make_aead_key(cfg.cipher, &subkey)?;
            let plain = open_in_place(&key, Nonce::assume_unique_for_key([0u8; 12]), ct)?;
            let (target, consumed) = decode_wire_target(&plain)
                .map_err(|e| Error::new(ErrorKind::InvalidData, e.to_string()))?;
            Ok((target, plain[consumed..].to_vec()))
        }
        ShadowsocksCipher::Blake3Aes128Gcm2022 | ShadowsocksCipher::Blake3Aes256Gcm2022 => {
            if packet.len() < 16 + AEAD_TAG_LEN {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "SIP022 AES-GCM UDP packet too short",
                ));
            }
            let enc_sep: [u8; 16] = packet[0..16].try_into().unwrap();
            let sep = aes_ecb_decrypt_block(cfg.cipher, &cfg.master_key, &enc_sep);
            let subkey = derive_session_subkey(cfg.cipher, &cfg.master_key, &sep[0..8]);
            let key = make_aead_key(cfg.cipher, &subkey)?;
            let nonce_bytes: [u8; 12] = sep[4..16].try_into().unwrap();
            let plain = open_in_place(
                &key,
                Nonce::assume_unique_for_key(nonce_bytes),
                &packet[16..],
            )?;
            parse_sip022_server_udp_body(&plain, expected_client_session_id)
        }
        ShadowsocksCipher::Blake3ChaCha20Poly13052022 => {
            if packet.len() < 24 + AEAD_TAG_LEN {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "SIP022 XChaCha20 UDP packet too short",
                ));
            }
            let aead = XChaCha20Poly1305::new_from_slice(&cfg.master_key)
                .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid 32-byte PSK"))?;
            let nonce_arr: [u8; 24] = packet[0..24].try_into().unwrap();
            let nonce = XNonce::from(nonce_arr);
            let plain = aead.decrypt(&nonce, &packet[24..]).map_err(|_| {
                Error::new(
                    ErrorKind::InvalidData,
                    "SIP022 XChaCha20-Poly1305 UDP auth failed",
                )
            })?;
            if plain.len() < 16 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "SIP022 XChaCha20 UDP body too short",
                ));
            }
            parse_sip022_server_udp_body(&plain[16..], expected_client_session_id)
        }
    }
}

fn parse_sip022_server_udp_body(
    body: &[u8],
    expected_client_session_id: u64,
) -> Result<(TargetAddr, Vec<u8>), Error> {
    // type(1) + timestamp(8) + client_session_id(8) + padding_len(2) = 19 bytes
    if body.len() < 19 || body[0] != SIP022_HEADER_TYPE_SERVER {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid SIP022 server UDP body header",
        ));
    }
    let srv_ts = u64::from_be_bytes(body[1..9].try_into().unwrap());
    if unix_timestamp_secs().abs_diff(srv_ts) > SIP022_MAX_TIMESTAMP_SKEW_SECS {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "SIP022 server UDP timestamp skew exceeded 30s",
        ));
    }
    let resp_client_sid = u64::from_be_bytes(body[9..17].try_into().unwrap());
    if resp_client_sid != expected_client_session_id {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "SIP022 server UDP client_session_id mismatch",
        ));
    }
    let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
    let addr_start = 19 + pad_len;
    if addr_start >= body.len() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "SIP022 server UDP padding exceeds packet length",
        ));
    }
    let (target, consumed) = decode_wire_target(&body[addr_start..])
        .map_err(|e| Error::new(ErrorKind::InvalidData, e.to_string()))?;
    Ok((target, body[addr_start + consumed..].to_vec()))
}

/// Active outbound UDP session talking to a Shadowsocks AEAD / AEAD-2022 server.
pub struct ShadowsocksUdpSession {
    socket: UdpSocket,
    server_addr: SocketAddr,
    cfg: ShadowsocksOutboundConfig,
    client_session_id: u64,
    next_packet_id: AtomicU64,
}

impl ShadowsocksUdpSession {
    /// Connects a local UDP socket to the Shadowsocks server resolved via `ResolvePurpose::Bootstrap`.
    pub async fn connect(
        cfg: ShadowsocksOutboundConfig,
        connect_timeout: Duration,
        resolver: Arc<Resolver>,
    ) -> Result<Self, Error> {
        let server_addr = resolve_udp_target_with_resolver(
            &cfg.server,
            connect_timeout,
            &resolver,
            ResolvePurpose::Bootstrap,
        )
        .await?;
        let bind_addr = if server_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        let mut sid_bytes = [0u8; 8];
        fill_random(&mut sid_bytes)?;
        let client_session_id = u64::from_be_bytes(sid_bytes);
        Ok(Self {
            socket,
            server_addr,
            cfg,
            client_session_id,
            next_packet_id: AtomicU64::new(0),
        })
    }

    /// Encrypts and transmits a UDP datagram destined for `target`.
    pub async fn send_to(&self, target: &TargetAddr, payload: &[u8]) -> Result<(), Error> {
        let pid = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let wire =
            encode_shadowsocks_udp_packet(&self.cfg, target, payload, self.client_session_id, pid)?;
        self.socket.send_to(&wire, self.server_addr).await?;
        Ok(())
    }

    /// Receives and decrypts a response UDP datagram from the Shadowsocks server.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(TargetAddr, Vec<u8>), Error> {
        let (n, src) = self.socket.recv_from(buf).await?;
        if src != self.server_addr {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "ignoring Shadowsocks UDP datagram from unexpected source",
            ));
        }
        decode_shadowsocks_udp_packet(&self.cfg, &buf[..n], self.client_session_id)
    }
}

/// Asynchronous outbound dialer for Shadowsocks AEAD and AEAD-2022 servers.
pub struct ShadowsocksDialer;

impl ShadowsocksDialer {
    /// Connects a Shadowsocks TCP tunnel using the system resolver.
    pub async fn dial(
        cfg: &ShadowsocksOutboundConfig,
        target: &TargetAddr,
        connect_timeout: Duration,
    ) -> Result<OutboundStream, Error> {
        Self::dial_with_resolver(cfg, target, connect_timeout, Resolver::system_default()).await
    }

    /// Connects a Shadowsocks TCP tunnel using `resolver` (`ResolvePurpose::Bootstrap`).
    pub async fn dial_with_resolver(
        cfg: &ShadowsocksOutboundConfig,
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

        let tcp = DirectDialer::new(remaining)
            .with_resolver(resolver, ResolvePurpose::Bootstrap)
            .dial(&cfg.server)
            .await?;

        let stream = ShadowsocksStream::establish(tcp, cfg, target, deadline).await?;
        Ok(OutboundStream::boxed(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_weak_stream_ciphers_are_rejected() {
        for weak in [
            "rc4-md5",
            "aes-128-cfb",
            "aes-256-cfb",
            "aes-128-ctr",
            "aes-256-ctr",
            "bf-cfb",
            "chacha20",
            "none",
            "plain",
        ] {
            assert!(
                weak.parse::<ShadowsocksCipher>().is_err(),
                "weak cipher {weak} must be rejected"
            );
        }

        for strong in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
        ] {
            assert!(strong.parse::<ShadowsocksCipher>().is_ok());
        }
    }

    #[test]
    fn test_md5_rfc1321_vectors_and_debug_redaction() {
        assert_eq!(
            md5_digest(b""),
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ]
        );
        assert_eq!(
            md5_digest(b"abc"),
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ]
        );

        let cfg = ShadowsocksOutboundConfig::new(
            "192.0.2.1:8388".parse().unwrap(),
            ShadowsocksCipher::Aes256Gcm,
            "super-secret-ss-password",
        )
        .unwrap();
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-ss-password"));
    }

    #[test]
    fn test_aead2022_psk_length_validation() {
        // 16-byte key base64 = 24 chars
        let psk16 = "AAAAAAAAAAAAAAAAAAAAAA==";
        let psk32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

        assert!(
            ShadowsocksOutboundConfig::new(
                "192.0.2.1:8388".parse().unwrap(),
                ShadowsocksCipher::Blake3Aes128Gcm2022,
                psk16
            )
            .is_ok()
        );
        assert!(
            ShadowsocksOutboundConfig::new(
                "192.0.2.1:8388".parse().unwrap(),
                ShadowsocksCipher::Blake3Aes128Gcm2022,
                psk32
            )
            .is_err()
        );
        assert!(
            ShadowsocksOutboundConfig::new(
                "192.0.2.1:8388".parse().unwrap(),
                ShadowsocksCipher::Blake3Aes256Gcm2022,
                psk32
            )
            .is_ok()
        );
    }
}
