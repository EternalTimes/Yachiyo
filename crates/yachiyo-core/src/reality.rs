// SPDX-License-Identifier: AGPL-3.0-only

//! Pure-Rust XTLS REALITY (TLS 1.3) client transport built on `ring` with zero extra dependencies.
//!
//! Implements:
//! - Constant-time RFC 7748 X25519 scalar multiplication (allowing a single ephemeral keypair
//!   to derive both the REALITY `AuthKey` against the server's static public key and the
//!   TLS 1.3 ECDHE handshake shared secret against `ServerHello.key_share`).
//! - XTLS REALITY `ClientHello.legacy_session_id` AES-256-GCM authentication sealing.
//! - RFC 8446 TLS 1.3 client handshake (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
//!   `TLS_CHACHA20_POLY1305_SHA256`).
//! - REALITY temporary Ed25519 X.509 certificate verification via `HMAC-SHA512(auth_key, pubkey)`
//!   plus Ed25519 `CertificateVerify` and TLS 1.3 `Finished` verification.
//! - Bidirectional `AsyncRead` / `AsyncWrite` TLS 1.3 record layer with `close_notify` shutdown.

use std::fmt;
use std::io::{Error, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm as AeadAlgorithm, CHACHA20_POLY1305, LessSafeKey,
    Nonce, UnboundKey,
};
use ring::digest::{self, Context as DigestContext};
use ring::hkdf;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, UnparsedPublicKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;

const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_RECORD_ALERT: u8 = 0x15;
const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_RECORD_APPLICATION_DATA: u8 = 0x17;

const HS_CLIENT_HELLO: u8 = 0x01;
const HS_SERVER_HELLO: u8 = 0x02;
const HS_NEW_SESSION_TICKET: u8 = 0x04;
const HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HS_CERTIFICATE: u8 = 0x0B;
const HS_CERTIFICATE_VERIFY: u8 = 0x0F;
const HS_FINISHED: u8 = 0x14;

const CS_TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const CS_TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const GROUP_X25519: u16 = 0x001D;
const SIG_ED25519: u16 = 0x0807;

const MAX_TLS_PLAINTEXT_LEN: usize = 16_384;
const MAX_TLS_CIPHERTEXT_LEN: usize = MAX_TLS_PLAINTEXT_LEN + 256;
const AEAD_TAG_LEN: usize = 16;

// ============================================================================
// 1. REALITY Configuration & Key/ShortId Parsing
// ============================================================================

/// Validated XTLS REALITY client configuration attached to a VLESS outbound.
#[derive(Clone, PartialEq, Eq)]
pub struct RealityConfig {
    /// Server's static 32-byte X25519 public key.
    pub public_key: [u8; 32],
    /// Optional 0..=8 byte short ID (zero-padded on the right).
    pub short_id: [u8; 8],
    /// Original byte length of `short_id` (0..=8).
    pub short_id_len: usize,
}

impl fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityConfig")
            .field("public_key", &"[REDACTED_REALITY_PUBKEY]")
            .field("short_id_len", &self.short_id_len)
            .finish()
    }
}

impl RealityConfig {
    /// Parses a REALITY configuration from base64/base64url `public_key` and optional hex `short_id`.
    pub fn parse(public_key_str: &str, short_id_str: Option<&str>) -> Result<Self, String> {
        let pk_bytes = decode_base64_flex(public_key_str.trim())
            .map_err(|e| format!("invalid REALITY public_key: {e}"))?;
        if pk_bytes.len() != 32 {
            return Err(format!(
                "REALITY public_key must decode to 32 bytes (got {})",
                pk_bytes.len()
            ));
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&pk_bytes);

        let mut short_id = [0u8; 8];
        let mut short_id_len = 0usize;
        if let Some(raw_sid) = short_id_str {
            let sid = raw_sid.trim();
            if !sid.is_empty() {
                if sid.len() > 16 || sid.len() % 2 != 0 {
                    return Err(
                        "REALITY short_id must be an even-length hex string of 0..=16 chars"
                            .to_string(),
                    );
                }
                let bytes = sid.as_bytes();
                short_id_len = bytes.len() / 2;
                for i in 0..short_id_len {
                    let hi = hex_val(bytes[i * 2])
                        .ok_or_else(|| "REALITY short_id contains non-hex character".to_string())?;
                    let lo = hex_val(bytes[i * 2 + 1])
                        .ok_or_else(|| "REALITY short_id contains non-hex character".to_string())?;
                    short_id[i] = (hi << 4) | lo;
                }
            }
        }

        Ok(Self {
            public_key,
            short_id,
            short_id_len,
        })
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes standard Base64 or Base64URL, with or without `=` padding.
fn decode_base64_flex(input: &str) -> Result<Vec<u8>, String> {
    let mut cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if cleaned.is_empty() {
        return Err("empty base64 string".to_string());
    }
    while cleaned.len() % 4 != 0 {
        cleaned.push(b'=');
    }
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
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

// ============================================================================
// 2. Constant-Time Pure-Rust RFC 7748 X25519 (5x51-bit Limbs)
// ============================================================================

const X25519_BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const MASK51: u64 = (1u64 << 51) - 1;

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let load64 =
            |off: usize| -> u64 { u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()) };
        let t0 = load64(0);
        let t1 = load64(6) >> 3;
        let t2 = load64(12) >> 6;
        let t3 = load64(19) >> 1;
        let t4 = load64(24) >> 12;
        Self([
            t0 & MASK51,
            t1 & MASK51,
            t2 & MASK51,
            t3 & MASK51,
            t4 & MASK51,
        ])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.0;
        // Full carry reduction
        for _ in 0..2 {
            let mut c = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c;
            c = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c;
            c = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c;
            c = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c;
            c = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c * 19;
        }
        // Conditional subtraction of p = 2^255 - 19
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 2*p to avoid underflow before reducing
        const P0: u64 = 0x000F_FFFF_FFFF_FFDA; // 2 * (2^51 - 19)
        const P1: u64 = 0x000F_FFFF_FFFF_FFFE; // 2 * (2^51 - 1)
        Self([
            (self.0[0] + P0) - rhs.0[0],
            (self.0[1] + P1) - rhs.0[1],
            (self.0[2] + P1) - rhs.0[2],
            (self.0[3] + P1) - rhs.0[3],
            (self.0[4] + P1) - rhs.0[4],
        ])
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;

        let mut t0 = (a[0] as u128) * (b[0] as u128)
            + (a[1] as u128) * b4_19
            + (a[2] as u128) * b3_19
            + (a[3] as u128) * b2_19
            + (a[4] as u128) * b1_19;
        let mut t1 = (a[0] as u128) * (b[1] as u128)
            + (a[1] as u128) * (b[0] as u128)
            + (a[2] as u128) * b4_19
            + (a[3] as u128) * b3_19
            + (a[4] as u128) * b2_19;
        let mut t2 = (a[0] as u128) * (b[2] as u128)
            + (a[1] as u128) * (b[1] as u128)
            + (a[2] as u128) * (b[0] as u128)
            + (a[3] as u128) * b4_19
            + (a[4] as u128) * b3_19;
        let mut t3 = (a[0] as u128) * (b[3] as u128)
            + (a[1] as u128) * (b[2] as u128)
            + (a[2] as u128) * (b[1] as u128)
            + (a[3] as u128) * (b[0] as u128)
            + (a[4] as u128) * b4_19;
        let mut t4 = (a[0] as u128) * (b[4] as u128)
            + (a[1] as u128) * (b[3] as u128)
            + (a[2] as u128) * (b[2] as u128)
            + (a[3] as u128) * (b[1] as u128)
            + (a[4] as u128) * (b[0] as u128);

        let mask = MASK51 as u128;
        t1 += t0 >> 51;
        t0 &= mask;
        t2 += t1 >> 51;
        t1 &= mask;
        t3 += t2 >> 51;
        t2 &= mask;
        t4 += t3 >> 51;
        t3 &= mask;
        t0 += (t4 >> 51) * 19;
        t4 &= mask;
        t1 += t0 >> 51;
        t0 &= mask;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    fn mul_a24(self) -> Self {
        const A24: u128 = 121_665;
        let mut t0 = (self.0[0] as u128) * A24;
        let mut t1 = (self.0[1] as u128) * A24;
        let mut t2 = (self.0[2] as u128) * A24;
        let mut t3 = (self.0[3] as u128) * A24;
        let mut t4 = (self.0[4] as u128) * A24;
        let mask = MASK51 as u128;
        t1 += t0 >> 51;
        t0 &= mask;
        t2 += t1 >> 51;
        t1 &= mask;
        t3 += t2 >> 51;
        t2 &= mask;
        t4 += t3 >> 51;
        t3 &= mask;
        t0 += (t4 >> 51) * 19;
        t4 &= mask;
        t1 += t0 >> 51;
        t0 &= mask;
        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    /// Computes `self^(2^255 - 21) mod p` (multiplicative inverse).
    fn invert(self) -> Self {
        let z2 = self.sq();
        let z9 = z2.sq().sq().mul(self);
        let z11 = z9.mul(z2);
        let t0 = z11.sq();
        let z_5_0 = t0.mul(z9);

        let mut t = z_5_0.sq();
        for _ in 1..5 {
            t = t.sq();
        }
        let z_10_0 = t.mul(z_5_0);

        t = z_10_0.sq();
        for _ in 1..10 {
            t = t.sq();
        }
        let z_20_0 = t.mul(z_10_0);

        t = z_20_0.sq();
        for _ in 1..20 {
            t = t.sq();
        }
        let z_40_0 = t.mul(z_20_0);

        t = z_40_0.sq();
        for _ in 1..10 {
            t = t.sq();
        }
        let z_50_0 = t.mul(z_10_0);

        t = z_50_0.sq();
        for _ in 1..50 {
            t = t.sq();
        }
        let z_100_0 = t.mul(z_50_0);

        t = z_100_0.sq();
        for _ in 1..100 {
            t = t.sq();
        }
        t = t.mul(z_100_0);

        for _ in 0..50 {
            t = t.sq();
        }
        t = t.mul(z_50_0);

        for _ in 0..5 {
            t = t.sq();
        }
        t.mul(z11)
    }

    #[inline]
    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(swap & 1);
        for i in 0..5 {
            let diff = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= diff;
            b.0[i] ^= diff;
        }
    }
}

/// Constant-time RFC 7748 X25519 scalar multiplication.
pub fn x25519(scalar: [u8; 32], u_coord: [u8; 32]) -> [u8; 32] {
    let mut k = scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let mut u = u_coord;
    u[31] &= 127;

    let x_1 = Fe::from_bytes(&u);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));
    }

    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);
    x_2.mul(z_2.invert()).to_bytes()
}

// ============================================================================
// 3. TLS 1.3 Key Schedule, Record Cipher & X.509 Ed25519 Cert Extractor
// ============================================================================

#[derive(Clone, Copy)]
struct Tls13CipherSpec {
    aead: &'static AeadAlgorithm,
    key_len: usize,
    hkdf_alg: hkdf::Algorithm,
    digest_alg: &'static digest::Algorithm,
    hmac_alg: hmac::Algorithm,
    hash_len: usize,
}

impl Tls13CipherSpec {
    fn from_id(id: u16) -> Result<Self, Error> {
        match id {
            CS_TLS_AES_128_GCM_SHA256 => Ok(Self {
                aead: &AES_128_GCM,
                key_len: 16,
                hkdf_alg: hkdf::HKDF_SHA256,
                digest_alg: &digest::SHA256,
                hmac_alg: hmac::HMAC_SHA256,
                hash_len: 32,
            }),
            CS_TLS_AES_256_GCM_SHA384 => Ok(Self {
                aead: &AES_256_GCM,
                key_len: 32,
                hkdf_alg: hkdf::HKDF_SHA384,
                digest_alg: &digest::SHA384,
                hmac_alg: hmac::HMAC_SHA384,
                hash_len: 48,
            }),
            CS_TLS_CHACHA20_POLY1305_SHA256 => Ok(Self {
                aead: &CHACHA20_POLY1305,
                key_len: 32,
                hkdf_alg: hkdf::HKDF_SHA256,
                digest_alg: &digest::SHA256,
                hmac_alg: hmac::HMAC_SHA256,
                hash_len: 32,
            }),
            other => Err(Error::new(
                ErrorKind::InvalidData,
                format!("unsupported TLS 1.3 cipher suite 0x{other:04x}"),
            )),
        }
    }
}

struct LenKeyType(usize);
impl hkdf::KeyType for LenKeyType {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_extract(alg: hkdf::Algorithm, salt: &[u8], ikm: &[u8]) -> hkdf::Prk {
    hkdf::Salt::new(alg, salt).extract(ikm)
}

fn hkdf_expand_raw(prk: &hkdf::Prk, info: &[u8], out_len: usize) -> Vec<u8> {
    let info_slice = [info];
    let okm = prk
        .expand(&info_slice, LenKeyType(out_len))
        .expect("HKDF-Expand length valid");
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out).expect("HKDF-Expand fill");
    out
}

fn hkdf_expand_label(prk: &hkdf::Prk, label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let mut full_label = Vec::with_capacity(6 + label.len());
    full_label.extend_from_slice(b"tls13 ");
    full_label.extend_from_slice(label);

    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push(full_label.len() as u8);
    hkdf_label.extend_from_slice(&full_label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    hkdf_expand_raw(prk, &hkdf_label, out_len)
}

#[cfg(test)]
fn derive_secret(
    spec: &Tls13CipherSpec,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    let prk = hkdf::Prk::new_less_safe(spec.hkdf_alg, secret);
    hkdf_expand_label(&prk, label, transcript_hash, spec.hash_len)
}

fn empty_hash(alg: &'static digest::Algorithm) -> Vec<u8> {
    digest::digest(alg, &[]).as_ref().to_vec()
}

struct RecordCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl RecordCipher {
    fn from_traffic_secret(spec: &Tls13CipherSpec, traffic_secret: &[u8]) -> Result<Self, Error> {
        let prk = hkdf::Prk::new_less_safe(spec.hkdf_alg, traffic_secret);
        let key_bytes = hkdf_expand_label(&prk, b"key", &[], spec.key_len);
        let iv_bytes = hkdf_expand_label(&prk, b"iv", &[], 12);
        let unbound = UnboundKey::new(spec.aead, &key_bytes)
            .map_err(|_| Error::other("invalid TLS 1.3 traffic key length"))?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> Result<Nonce, Error> {
        if self.seq == u64::MAX {
            return Err(Error::other("TLS 1.3 record sequence number exhausted"));
        }
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        self.seq += 1;
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    fn encrypt_record(&mut self, inner_type: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let ciphertext_len = payload.len() + 1 + AEAD_TAG_LEN;
        let header = [
            TLS_RECORD_APPLICATION_DATA,
            0x03,
            0x03,
            (ciphertext_len >> 8) as u8,
            (ciphertext_len & 0xFF) as u8,
        ];
        let mut in_out = Vec::with_capacity(ciphertext_len);
        in_out.extend_from_slice(payload);
        in_out.push(inner_type);
        let nonce = self.next_nonce()?;
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(header), &mut in_out)
            .map_err(|_| Error::other("TLS 1.3 record encryption failed"))?;
        let mut record = Vec::with_capacity(5 + in_out.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&in_out);
        Ok(record)
    }

    fn decrypt_record(
        &mut self,
        header: [u8; 5],
        ciphertext: &[u8],
    ) -> Result<(u8, Vec<u8>), Error> {
        if ciphertext.len() < 1 + AEAD_TAG_LEN {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "TLS 1.3 encrypted record too short",
            ));
        }
        let mut buf = ciphertext.to_vec();
        let nonce = self.next_nonce()?;
        let plain_len = self
            .key
            .open_in_place(nonce, Aad::from(header), &mut buf)
            .map_err(|_| {
                Error::new(
                    ErrorKind::InvalidData,
                    "TLS 1.3 record AEAD authentication failed",
                )
            })?
            .len();
        buf.truncate(plain_len);
        // Strip trailing zero padding per RFC 8446 §5.4
        while buf.last() == Some(&0) {
            buf.pop();
        }
        let inner_type = buf.pop().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "TLS 1.3 inner plaintext missing content type",
            )
        })?;
        Ok((inner_type, buf))
    }
}

/// Minimal ASN.1 DER TLV parser for extracting Ed25519 public key & 64-byte signature
/// from XTLS REALITY's temporary X.509 certificate.
fn der_read_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    if data.len() < 2 {
        return Err(Error::new(ErrorKind::InvalidData, "truncated DER TLV"));
    }
    let tag = data[0];
    let len_byte = data[1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || data.len() < 2 + num_bytes {
            return Err(Error::new(ErrorKind::InvalidData, "invalid DER length"));
        }
        let mut len = 0usize;
        for &b in &data[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    if data.len() < hdr_len + len {
        return Err(Error::new(ErrorKind::InvalidData, "truncated DER value"));
    }
    Ok((tag, &data[hdr_len..hdr_len + len], &data[hdr_len + len..]))
}

/// Extracts `(ed25519_pubkey_32B, signature_64B)` from a REALITY temporary X.509 DER cert.
fn extract_reality_ed25519_cert(cert_der: &[u8]) -> Result<([u8; 32], [u8; 64]), Error> {
    let (tag, cert_seq, _) = der_read_tlv(cert_der)?;
    if tag != 0x30 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "X.509 certificate is not a SEQUENCE",
        ));
    }
    let (tbs_tag, tbs_body, rest) = der_read_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "X.509 tbsCertificate is not a SEQUENCE",
        ));
    }
    let (_alg_tag, _alg_body, rest) = der_read_tlv(rest)?;
    let (sig_tag, sig_bits, _) = der_read_tlv(rest)?;
    if sig_tag != 0x03 || sig_bits.len() != 65 || sig_bits[0] != 0x00 {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "server certificate signature is not a 64-byte REALITY HMAC-SHA512 digest",
        ));
    }
    let mut cert_sig = [0u8; 64];
    cert_sig.copy_from_slice(&sig_bits[1..65]);

    // Walk TBSCertificate fields: [0] version (optional), serial, signatureAlg, issuer,
    // validity, subject, subjectPublicKeyInfo
    let mut cur = tbs_body;
    if cur.first() == Some(&0xA0) {
        let (_, _, next) = der_read_tlv(cur)?;
        cur = next;
    }
    for _ in 0..5 {
        let (_, _, next) = der_read_tlv(cur)?;
        cur = next;
    }
    let (spki_tag, spki_body, _) = der_read_tlv(cur)?;
    if spki_tag != 0x30 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "X.509 subjectPublicKeyInfo is not a SEQUENCE",
        ));
    }
    let (alg_id_tag, alg_id_body, spki_rest) = der_read_tlv(spki_body)?;
    if alg_id_tag != 0x30 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid SPKI algorithm identifier",
        ));
    }
    let (oid_tag, oid_bytes, _) = der_read_tlv(alg_id_body)?;
    // Ed25519 OID: 1.3.101.112 -> 0x2B, 0x65, 0x70
    if oid_tag != 0x06 || oid_bytes != [0x2B, 0x65, 0x70] {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "server certificate public key is not Ed25519 (REALITY fallback or non-REALITY peer)",
        ));
    }
    let (pk_tag, pk_bits, _) = der_read_tlv(spki_rest)?;
    if pk_tag != 0x03 || pk_bits.len() != 33 || pk_bits[0] != 0x00 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid Ed25519 public key bit string length",
        ));
    }
    let mut ed25519_pub = [0u8; 32];
    ed25519_pub.copy_from_slice(&pk_bits[1..33]);
    Ok((ed25519_pub, cert_sig))
}

// ============================================================================
// 4. ClientHello Builder & ServerHello / Handshake Parsers
// ============================================================================

struct RealityClientHello {
    ch_msg: Vec<u8>,
    eph_scalar: [u8; 32],
    auth_key: [u8; 32],
}

fn build_reality_client_hello(
    sni: &str,
    reality: &RealityConfig,
    alpn: &[String],
) -> Result<RealityClientHello, Error> {
    let rng = SystemRandom::new();
    let mut eph_scalar = [0u8; 32];
    rng.fill(&mut eph_scalar)
        .map_err(|_| Error::other("CSPRNG failure generating X25519 ephemeral key"))?;
    let eph_pub = x25519(eph_scalar, X25519_BASEPOINT);

    let reality_shared = x25519(eph_scalar, reality.public_key);
    if reality_shared.iter().all(|&b| b == 0) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "REALITY X25519 shared secret is all-zero (invalid public_key)",
        ));
    }

    let mut client_random = [0u8; 32];
    rng.fill(&mut client_random)
        .map_err(|_| Error::other("CSPRNG failure generating ClientHello random"))?;

    // AuthKey = HKDF-SHA256(salt = random[0..20], ikm = reality_shared, info = "REALITY", 32)
    let prk = hkdf_extract(hkdf::HKDF_SHA256, &client_random[0..20], &reality_shared);
    let auth_key_vec = hkdf_expand_raw(&prk, b"REALITY", 32);
    let mut auth_key = [0u8; 32];
    auth_key.copy_from_slice(&auth_key_vec);

    // Assemble TLS 1.3 extensions
    let mut exts = Vec::with_capacity(256);

    // 1. SNI (0x0000)
    if !sni.is_empty() {
        let name_bytes = sni.as_bytes();
        let entry_len = 1 + 2 + name_bytes.len();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(name_bytes);
    }

    // 2. supported_groups (0x000A): X25519 (0x001D)
    exts.extend_from_slice(&0x000Au16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());

    // 3. signature_algorithms (0x000D): Ed25519, ECDSA-P256-SHA256, RSA-PSS-SHA256
    let sig_algs: &[u16] = &[SIG_ED25519, 0x0403, 0x0804, 0x0503, 0x0805];
    exts.extend_from_slice(&0x000Du16.to_be_bytes());
    exts.extend_from_slice(&((2 + sig_algs.len() * 2) as u16).to_be_bytes());
    exts.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for &sa in sig_algs {
        exts.extend_from_slice(&sa.to_be_bytes());
    }

    // 4. ALPN (0x0010) if configured
    if !alpn.is_empty() {
        let mut alpn_list = Vec::new();
        for proto in alpn {
            let pb = proto.as_bytes();
            if !pb.is_empty() && pb.len() <= 255 {
                alpn_list.push(pb.len() as u8);
                alpn_list.extend_from_slice(pb);
            }
        }
        if !alpn_list.is_empty() {
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&((2 + alpn_list.len()) as u16).to_be_bytes());
            exts.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&alpn_list);
        }
    }

    // 5. supported_versions (0x002B): TLS 1.3 (0x0304)
    exts.extend_from_slice(&0x002Bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    // 6. key_share (0x0033): X25519 ephemeral public key
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&((2 + 2 + 2 + 32) as u16).to_be_bytes());
    exts.extend_from_slice(&((2 + 2 + 32) as u16).to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(&eph_pub);

    // Build ClientHello handshake message with 32-byte zeroed SessionID
    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&client_random);
    body.push(32); // legacy_session_id len = 32
    let sid_offset_in_body = body.len();
    body.extend_from_slice(&[0u8; 32]); // zeroed session_id for AAD
    // cipher_suites
    let suites: &[u16] = &[
        CS_TLS_AES_128_GCM_SHA256,
        CS_TLS_AES_256_GCM_SHA384,
        CS_TLS_CHACHA20_POLY1305_SHA256,
    ];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for &cs in suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = [null]
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut ch_msg = Vec::with_capacity(4 + body.len());
    ch_msg.push(HS_CLIENT_HELLO);
    let blen = body.len();
    ch_msg.push(((blen >> 16) & 0xFF) as u8);
    ch_msg.push(((blen >> 8) & 0xFF) as u8);
    ch_msg.push((blen & 0xFF) as u8);
    ch_msg.extend_from_slice(&body);

    // Seal 16-byte REALITY payload into 32-byte SessionID using AES-256-GCM
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut sid_plain = Vec::with_capacity(32);
    sid_plain.extend_from_slice(&[1, 8, 24, 0]); // XTLS REALITY client version bytes
    sid_plain.extend_from_slice(&ts.to_be_bytes());
    sid_plain.extend_from_slice(&reality.short_id);

    let aead_key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &auth_key)
            .map_err(|_| Error::other("invalid REALITY AES-256-GCM key"))?,
    );
    let nonce_bytes: [u8; 12] = client_random[20..32].try_into().unwrap();
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(ch_msg.as_slice()),
            &mut sid_plain,
        )
        .map_err(|_| Error::other("REALITY SessionID sealing failed"))?;

    let sid_offset = 4 + sid_offset_in_body;
    ch_msg[sid_offset..sid_offset + 32].copy_from_slice(&sid_plain);

    Ok(RealityClientHello {
        ch_msg,
        eph_scalar,
        auth_key,
    })
}

struct ParsedServerHello {
    cipher_suite: u16,
    server_x25519_pub: [u8; 32],
}

fn parse_server_hello(body: &[u8]) -> Result<ParsedServerHello, Error> {
    // legacy_version(2) + random(32) + sid_len(1)
    if body.len() < 35 {
        return Err(Error::new(ErrorKind::InvalidData, "ServerHello too short"));
    }
    // Detect HelloRetryRequest magic random
    const HRR_RANDOM: [u8; 32] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8,
        0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8,
        0x33, 0x9C,
    ];
    if body[2..34] == HRR_RANDOM {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "unexpected TLS 1.3 HelloRetryRequest during REALITY handshake",
        ));
    }
    let sid_len = body[34] as usize;
    let mut idx = 35 + sid_len;
    if body.len() < idx + 5 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "ServerHello missing cipher suite / extensions",
        ));
    }
    let cipher_suite = u16::from_be_bytes([body[idx], body[idx + 1]]);
    idx += 3; // skip cipher_suite(2) + compression_method(1)
    let exts_len = u16::from_be_bytes([body[idx], body[idx + 1]]) as usize;
    idx += 2;
    if body.len() < idx + exts_len {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "ServerHello truncated extensions",
        ));
    }
    let mut ext_slice = &body[idx..idx + exts_len];
    let mut tls13_ok = false;
    let mut server_pub: Option<[u8; 32]> = None;

    while ext_slice.len() >= 4 {
        let etype = u16::from_be_bytes([ext_slice[0], ext_slice[1]]);
        let elen = u16::from_be_bytes([ext_slice[2], ext_slice[3]]) as usize;
        if ext_slice.len() < 4 + elen {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "ServerHello truncated extension body",
            ));
        }
        let edata = &ext_slice[4..4 + elen];
        ext_slice = &ext_slice[4 + elen..];
        match etype {
            0x002B if edata == [0x03, 0x04] => tls13_ok = true,
            0x0033 if edata.len() == 36 => {
                let grp = u16::from_be_bytes([edata[0], edata[1]]);
                let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
                if grp == GROUP_X25519 && klen == 32 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&edata[4..36]);
                    server_pub = Some(pk);
                }
            }
            _ => {}
        }
    }

    if !tls13_ok {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "ServerHello did not negotiate TLS 1.3",
        ));
    }
    let server_x25519_pub = server_pub.ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidData,
            "ServerHello missing X25519 key_share",
        )
    })?;

    Ok(ParsedServerHello {
        cipher_suite,
        server_x25519_pub,
    })
}

async fn read_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
    deadline: Instant,
) -> Result<([u8; 5], Vec<u8>), Error> {
    let mut hdr = [0u8; 5];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::TimedOut,
                "REALITY TLS record header read timed out",
            )
        })??;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_TLS_CIPHERTEXT_LEN {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("TLS record length {len} exceeds maximum"),
        ));
    }
    let mut payload = vec![0u8; len];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut payload))
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::TimedOut,
                "REALITY TLS record body read timed out",
            )
        })??;
    Ok((hdr, payload))
}

// ============================================================================
// 5. RealityStream<S> (AsyncRead + AsyncWrite)
// ============================================================================

/// Async TLS 1.3 stream authenticated via XTLS REALITY.
pub struct RealityStream<S> {
    inner: S,
    read_cipher: RecordCipher,
    write_cipher: RecordCipher,
    // Read state
    rec_hdr: [u8; 5],
    rec_hdr_pos: usize,
    rec_body: Vec<u8>,
    rec_body_pos: usize,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    // Write state
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_plain_len: usize,
    close_queued: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> RealityStream<S> {
    /// Performs a full XTLS REALITY TLS 1.3 handshake over `inner` within `deadline`.
    pub async fn connect(
        mut inner: S,
        sni: &str,
        reality: &RealityConfig,
        alpn: &[String],
        deadline: Instant,
    ) -> Result<Self, Error> {
        let RealityClientHello {
            ch_msg,
            eph_scalar,
            auth_key,
        } = build_reality_client_hello(sni, reality, alpn)?;

        // Send ClientHello wrapped in TLS 1.0/1.2 record header (0x16 0x03 0x01)
        let mut ch_rec = Vec::with_capacity(5 + ch_msg.len());
        ch_rec.push(TLS_RECORD_HANDSHAKE);
        ch_rec.extend_from_slice(&[0x03, 0x01]);
        ch_rec.extend_from_slice(&(ch_msg.len() as u16).to_be_bytes());
        ch_rec.extend_from_slice(&ch_msg);

        tokio::time::timeout_at(deadline, inner.write_all(&ch_rec))
            .await
            .map_err(|_| {
                Error::new(ErrorKind::TimedOut, "REALITY ClientHello write timed out")
            })??;
        tokio::time::timeout_at(deadline, inner.flush())
            .await
            .map_err(|_| {
                Error::new(ErrorKind::TimedOut, "REALITY ClientHello flush timed out")
            })??;

        // Read ServerHello handshake message (may span or share a record)
        let mut hs_plain_buf = Vec::new();
        let sh_msg = loop {
            if hs_plain_buf.len() >= 4 {
                let mlen = ((hs_plain_buf[1] as usize) << 16)
                    | ((hs_plain_buf[2] as usize) << 8)
                    | (hs_plain_buf[3] as usize);
                if hs_plain_buf.len() >= 4 + mlen {
                    let msg: Vec<u8> = hs_plain_buf.drain(..4 + mlen).collect();
                    break msg;
                }
            }
            let (hdr, body) = read_tls_record(&mut inner, deadline).await?;
            match hdr[0] {
                TLS_RECORD_HANDSHAKE => hs_plain_buf.extend_from_slice(&body),
                TLS_RECORD_CHANGE_CIPHER_SPEC => continue,
                TLS_RECORD_ALERT => {
                    return Err(Error::new(
                        ErrorKind::ConnectionAborted,
                        format!("TLS alert received before ServerHello: {body:?}"),
                    ));
                }
                other => {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!("unexpected TLS record type 0x{other:02x} before ServerHello"),
                    ));
                }
            }
        };

        if sh_msg[0] != HS_SERVER_HELLO {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("expected ServerHello (0x02), got 0x{:02x}", sh_msg[0]),
            ));
        }
        let sh = parse_server_hello(&sh_msg[4..])?;
        let spec = Tls13CipherSpec::from_id(sh.cipher_suite)?;

        // Compute TLS 1.3 ECDHE shared secret with the SAME ephemeral scalar
        let tls_shared = x25519(eph_scalar, sh.server_x25519_pub);
        if tls_shared.iter().all(|&b| b == 0) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "server returned all-zero X25519 shared secret",
            ));
        }

        // TLS 1.3 Key Schedule (RFC 8446 §7.1)
        let mut transcript = DigestContext::new(spec.digest_alg);
        transcript.update(&ch_msg);
        transcript.update(&sh_msg);
        let ch_sh_hash = transcript.clone().finish();

        let zeros = vec![0u8; spec.hash_len];
        let early_secret = hkdf_extract(spec.hkdf_alg, &zeros, &zeros);
        let empty_h = empty_hash(spec.digest_alg);
        let derived_for_hs = hkdf_expand_label(&early_secret, b"derived", &empty_h, spec.hash_len);
        let handshake_secret = hkdf_extract(spec.hkdf_alg, &derived_for_hs, &tls_shared);

        let c_hs_traffic = hkdf_expand_label(
            &handshake_secret,
            b"c hs traffic",
            ch_sh_hash.as_ref(),
            spec.hash_len,
        );
        let s_hs_traffic = hkdf_expand_label(
            &handshake_secret,
            b"s hs traffic",
            ch_sh_hash.as_ref(),
            spec.hash_len,
        );

        let mut s_hs_cipher = RecordCipher::from_traffic_secret(&spec, &s_hs_traffic)?;
        let mut c_hs_cipher = RecordCipher::from_traffic_secret(&spec, &c_hs_traffic)?;

        // Read encrypted server handshake messages: EncryptedExtensions, Certificate, CertificateVerify, Finished
        let mut hs_enc_buf = Vec::new();
        let mut seen_ee = false;
        let mut verified_ed25519_pub: Option<[u8; 32]> = None;
        let mut seen_cert_verify = false;

        loop {
            while hs_enc_buf.len() < 4 || {
                let mlen = ((hs_enc_buf[1] as usize) << 16)
                    | ((hs_enc_buf[2] as usize) << 8)
                    | (hs_enc_buf[3] as usize);
                hs_enc_buf.len() < 4 + mlen
            } {
                let (hdr, body) = read_tls_record(&mut inner, deadline).await?;
                match hdr[0] {
                    TLS_RECORD_CHANGE_CIPHER_SPEC => continue,
                    TLS_RECORD_APPLICATION_DATA => {
                        let (inner_type, plain) = s_hs_cipher.decrypt_record(hdr, &body)?;
                        match inner_type {
                            TLS_RECORD_HANDSHAKE => hs_enc_buf.extend_from_slice(&plain),
                            TLS_RECORD_ALERT => {
                                return Err(Error::new(
                                    ErrorKind::ConnectionAborted,
                                    format!("TLS alert during REALITY handshake: {plain:?}"),
                                ));
                            }
                            other => {
                                return Err(Error::new(
                                    ErrorKind::InvalidData,
                                    format!(
                                        "unexpected inner TLS record 0x{other:02x} during handshake"
                                    ),
                                ));
                            }
                        }
                    }
                    TLS_RECORD_ALERT => {
                        return Err(Error::new(
                            ErrorKind::ConnectionAborted,
                            format!("plaintext TLS alert during REALITY handshake: {body:?}"),
                        ));
                    }
                    other => {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            format!("unexpected outer TLS record 0x{other:02x} during handshake"),
                        ));
                    }
                }
            }

            let mlen = ((hs_enc_buf[1] as usize) << 16)
                | ((hs_enc_buf[2] as usize) << 8)
                | (hs_enc_buf[3] as usize);
            let msg: Vec<u8> = hs_enc_buf.drain(..4 + mlen).collect();
            let mtype = msg[0];
            let mbody = &msg[4..];

            match mtype {
                HS_ENCRYPTED_EXTENSIONS => {
                    seen_ee = true;
                    transcript.update(&msg);
                }
                HS_CERTIFICATE => {
                    if !seen_ee {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "Certificate received before EncryptedExtensions",
                        ));
                    }
                    let leaf_der = parse_tls13_first_cert(mbody)?;
                    let (ed25519_pub, cert_sig) = extract_reality_ed25519_cert(leaf_der)?;

                    // REALITY cryptographic authentication:
                    // cert.signature MUST equal HMAC-SHA512(auth_key, ed25519_pub)
                    let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, &auth_key);
                    hmac::verify(&hmac_key, &ed25519_pub, &cert_sig).map_err(|_| {
                        Error::new(
                            ErrorKind::PermissionDenied,
                            "REALITY server certificate HMAC-SHA512 verification failed (wrong public_key/short_id or MITM)",
                        )
                    })?;

                    verified_ed25519_pub = Some(ed25519_pub);
                    transcript.update(&msg);
                }
                HS_CERTIFICATE_VERIFY => {
                    let pub_key = verified_ed25519_pub.ok_or_else(|| {
                        Error::new(
                            ErrorKind::InvalidData,
                            "CertificateVerify received before REALITY Certificate",
                        )
                    })?;
                    if mbody.len() < 4 {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "CertificateVerify too short",
                        ));
                    }
                    let scheme = u16::from_be_bytes([mbody[0], mbody[1]]);
                    let sig_len = u16::from_be_bytes([mbody[2], mbody[3]]) as usize;
                    if scheme != SIG_ED25519 || mbody.len() != 4 + sig_len {
                        return Err(Error::new(
                            ErrorKind::PermissionDenied,
                            format!("unexpected REALITY CertificateVerify scheme 0x{scheme:04x}"),
                        ));
                    }
                    let th = transcript.clone().finish();
                    let mut signed_content = Vec::with_capacity(64 + 34 + th.as_ref().len());
                    signed_content.extend_from_slice(&[0x20u8; 64]);
                    signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                    signed_content.extend_from_slice(th.as_ref());

                    UnparsedPublicKey::new(&ED25519, &pub_key)
                        .verify(&signed_content, &mbody[4..])
                        .map_err(|_| {
                            Error::new(
                                ErrorKind::PermissionDenied,
                                "REALITY Ed25519 CertificateVerify signature invalid",
                            )
                        })?;

                    seen_cert_verify = true;
                    transcript.update(&msg);
                }
                HS_FINISHED => {
                    if !seen_cert_verify {
                        return Err(Error::new(
                            ErrorKind::PermissionDenied,
                            "server Finished received without verified REALITY CertificateVerify",
                        ));
                    }
                    let s_hs_prk = hkdf::Prk::new_less_safe(spec.hkdf_alg, &s_hs_traffic);
                    let s_fin_key_bytes =
                        hkdf_expand_label(&s_hs_prk, b"finished", &[], spec.hash_len);
                    let s_fin_key = hmac::Key::new(spec.hmac_alg, &s_fin_key_bytes);
                    let th = transcript.clone().finish();
                    hmac::verify(&s_fin_key, th.as_ref(), mbody).map_err(|_| {
                        Error::new(
                            ErrorKind::InvalidData,
                            "TLS 1.3 server Finished MAC verification failed",
                        )
                    })?;
                    transcript.update(&msg);
                    break;
                }
                other => {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!("unexpected handshake message 0x{other:02x} during REALITY"),
                    ));
                }
            }
        }

        // Derive Application Traffic Secrets
        let server_finished_hash = transcript.clone().finish();
        let derived_for_master =
            hkdf_expand_label(&handshake_secret, b"derived", &empty_h, spec.hash_len);
        let master_secret = hkdf_extract(spec.hkdf_alg, &derived_for_master, &zeros);
        let c_ap_traffic = hkdf_expand_label(
            &master_secret,
            b"c ap traffic",
            server_finished_hash.as_ref(),
            spec.hash_len,
        );
        let s_ap_traffic = hkdf_expand_label(
            &master_secret,
            b"s ap traffic",
            server_finished_hash.as_ref(),
            spec.hash_len,
        );

        // Compute and send Client Finished (+ middlebox ChangeCipherSpec)
        let c_hs_prk = hkdf::Prk::new_less_safe(spec.hkdf_alg, &c_hs_traffic);
        let c_fin_key_bytes = hkdf_expand_label(&c_hs_prk, b"finished", &[], spec.hash_len);
        let c_fin_key = hmac::Key::new(spec.hmac_alg, &c_fin_key_bytes);
        let c_verify_data = hmac::sign(&c_fin_key, server_finished_hash.as_ref());

        let mut c_fin_msg = Vec::with_capacity(4 + c_verify_data.as_ref().len());
        c_fin_msg.push(HS_FINISHED);
        let vlen = c_verify_data.as_ref().len();
        c_fin_msg.push(((vlen >> 16) & 0xFF) as u8);
        c_fin_msg.push(((vlen >> 8) & 0xFF) as u8);
        c_fin_msg.push((vlen & 0xFF) as u8);
        c_fin_msg.extend_from_slice(c_verify_data.as_ref());

        let enc_c_fin = c_hs_cipher.encrypt_record(TLS_RECORD_HANDSHAKE, &c_fin_msg)?;
        let mut c_flight = Vec::with_capacity(6 + enc_c_fin.len());
        c_flight.extend_from_slice(&[TLS_RECORD_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
        c_flight.extend_from_slice(&enc_c_fin);

        tokio::time::timeout_at(deadline, inner.write_all(&c_flight))
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::TimedOut,
                    "REALITY client Finished write timed out",
                )
            })??;
        tokio::time::timeout_at(deadline, inner.flush())
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::TimedOut,
                    "REALITY client Finished flush timed out",
                )
            })??;

        let read_cipher = RecordCipher::from_traffic_secret(&spec, &s_ap_traffic)?;
        let write_cipher = RecordCipher::from_traffic_secret(&spec, &c_ap_traffic)?;

        Ok(Self {
            inner,
            read_cipher,
            write_cipher,
            rec_hdr: [0u8; 5],
            rec_hdr_pos: 0,
            rec_body: Vec::new(),
            rec_body_pos: 0,
            plain_buf: Vec::new(),
            plain_pos: 0,
            read_eof: false,
            write_buf: Vec::new(),
            write_pos: 0,
            pending_plain_len: 0,
            close_queued: false,
        })
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        while self.write_pos < self.write_buf.len() {
            let n =
                match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(Error::new(
                            ErrorKind::WriteZero,
                            "failed to write REALITY TLS 1.3 record",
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

fn parse_tls13_first_cert(body: &[u8]) -> Result<&[u8], Error> {
    if body.is_empty() {
        return Err(Error::new(ErrorKind::InvalidData, "empty Certificate msg"));
    }
    let ctx_len = body[0] as usize;
    let idx = 1 + ctx_len;
    if body.len() < idx + 6 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "truncated TLS 1.3 Certificate list",
        ));
    }
    let list_len =
        ((body[idx] as usize) << 16) | ((body[idx + 1] as usize) << 8) | (body[idx + 2] as usize);
    if list_len < 3 || body.len() < idx + 3 + list_len {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid TLS 1.3 Certificate list length",
        ));
    }
    let c_start = idx + 3;
    let cert_len = ((body[c_start] as usize) << 16)
        | ((body[c_start + 1] as usize) << 8)
        | (body[c_start + 2] as usize);
    if body.len() < c_start + 3 + cert_len {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "truncated leaf certificate in TLS 1.3 Certificate message",
        ));
    }
    Ok(&body[c_start + 3..c_start + 3 + cert_len])
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncRead for RealityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), Error>> {
        let this = self.get_mut();

        loop {
            if this.plain_pos < this.plain_buf.len() {
                let avail = &this.plain_buf[this.plain_pos..];
                let to_copy = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..to_copy]);
                this.plain_pos += to_copy;
                if this.plain_pos == this.plain_buf.len() {
                    this.plain_buf.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }

            // Read 5-byte outer TLS record header
            while this.rec_hdr_pos < 5 {
                let mut rb = ReadBuf::new(&mut this.rec_hdr[this.rec_hdr_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            if this.rec_hdr_pos == 0 {
                                this.read_eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(Error::new(
                                ErrorKind::UnexpectedEof,
                                "unexpected EOF reading REALITY TLS record header",
                            )));
                        }
                        this.rec_hdr_pos += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            let rec_len = u16::from_be_bytes([this.rec_hdr[3], this.rec_hdr[4]]) as usize;
            if rec_len > MAX_TLS_CIPHERTEXT_LEN {
                return Poll::Ready(Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("REALITY TLS record length {rec_len} exceeds limit"),
                )));
            }
            if this.rec_body.len() != rec_len {
                this.rec_body.resize(rec_len, 0);
                this.rec_body_pos = 0;
            }

            while this.rec_body_pos < rec_len {
                let mut rb = ReadBuf::new(&mut this.rec_body[this.rec_body_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(Error::new(
                                ErrorKind::UnexpectedEof,
                                "unexpected EOF reading REALITY TLS record body",
                            )));
                        }
                        this.rec_body_pos += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            let hdr = this.rec_hdr;
            let body = std::mem::take(&mut this.rec_body);
            this.rec_hdr_pos = 0;
            this.rec_body_pos = 0;

            match hdr[0] {
                TLS_RECORD_CHANGE_CIPHER_SPEC => continue,
                TLS_RECORD_APPLICATION_DATA => {
                    let (inner_type, plain) = this.read_cipher.decrypt_record(hdr, &body)?;
                    match inner_type {
                        TLS_RECORD_APPLICATION_DATA => {
                            if !plain.is_empty() {
                                this.plain_buf = plain;
                                this.plain_pos = 0;
                            }
                        }
                        TLS_RECORD_HANDSHAKE => {
                            // Ignore post-handshake NewSessionTicket messages
                            if plain.first() == Some(&HS_NEW_SESSION_TICKET) || plain.is_empty() {
                                continue;
                            }
                        }
                        TLS_RECORD_ALERT => {
                            if plain.len() >= 2 && plain[1] == 0x00 {
                                // close_notify -> clean EOF
                                this.read_eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(Error::new(
                                ErrorKind::ConnectionAborted,
                                format!("REALITY TLS alert: {plain:?}"),
                            )));
                        }
                        other => {
                            return Poll::Ready(Err(Error::new(
                                ErrorKind::InvalidData,
                                format!("unexpected inner TLS content type 0x{other:02x}"),
                            )));
                        }
                    }
                }
                TLS_RECORD_ALERT => {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                other => {
                    return Poll::Ready(Err(Error::new(
                        ErrorKind::InvalidData,
                        format!("unexpected outer TLS record type 0x{other:02x}"),
                    )));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncWrite for RealityStream<S> {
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
            let to_send = buf.len().min(MAX_TLS_PLAINTEXT_LEN);
            this.write_buf = this
                .write_cipher
                .encrypt_record(TLS_RECORD_APPLICATION_DATA, &buf[..to_send])?;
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
        if !this.close_queued {
            // Send TLS 1.3 close_notify alert (level=warning(1), desc=close_notify(0))
            this.write_buf = this
                .write_cipher
                .encrypt_record(TLS_RECORD_ALERT, &[0x01, 0x00])?;
            this.write_pos = 0;
            this.close_queued = true;
        }
        if this.poll_flush_write_buf(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode_32(s: &str) -> [u8; 32] {
        let b = s.as_bytes();
        assert_eq!(b.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = (hex_val(b[i * 2]).unwrap() << 4) | hex_val(b[i * 2 + 1]).unwrap();
        }
        out
    }

    #[test]
    fn test_x25519_rfc7748_official_vectors() {
        // RFC 7748 §6.1 Diffie-Hellman test vector
        let alice_priv =
            hex_decode_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_expected =
            hex_decode_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv =
            hex_decode_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_expected =
            hex_decode_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_expected =
            hex_decode_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let alice_pub = x25519(alice_priv, X25519_BASEPOINT);
        let bob_pub = x25519(bob_priv, X25519_BASEPOINT);
        assert_eq!(alice_pub, alice_pub_expected);
        assert_eq!(bob_pub, bob_pub_expected);
        assert_eq!(x25519(alice_priv, bob_pub), shared_expected);
        assert_eq!(x25519(bob_priv, alice_pub), shared_expected);
    }

    #[test]
    fn test_reality_config_parse_and_redaction() {
        // 32-byte key in base64url without padding (exact `xray x25519` format)
        let cfg = RealityConfig::parse(
            "ZS1nOeOl-AJmaI7XMj2z_65hHi8uNLvkvHAWaHkP7HM",
            Some("0123456789abcdef"),
        )
        .unwrap();
        assert_eq!(cfg.short_id_len, 8);
        assert_eq!(
            cfg.short_id,
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED_REALITY_PUBKEY]"));
        assert!(!dbg.contains("ZS1nOeOl"));

        // Empty short_id is valid
        assert!(RealityConfig::parse("ZS1nOeOl-AJmaI7XMj2z_65hHi8uNLvkvHAWaHkP7HM", None).is_ok());
        // Invalid lengths rejected
        assert!(RealityConfig::parse("AAAA", None).is_err());
        assert!(
            RealityConfig::parse("ZS1nOeOl-AJmaI7XMj2z_65hHi8uNLvkvHAWaHkP7HM", Some("abc"))
                .is_err()
        );
        assert!(
            RealityConfig::parse(
                "ZS1nOeOl-AJmaI7XMj2z_65hHi8uNLvkvHAWaHkP7HM",
                Some("0123456789abcdef00")
            )
            .is_err()
        );
    }

    #[test]
    fn test_tls13_derive_secret_empty_hash() {
        let spec = Tls13CipherSpec::from_id(CS_TLS_AES_128_GCM_SHA256).unwrap();
        let eh = empty_hash(spec.digest_alg);
        assert_eq!(eh.len(), 32);
        // SHA-256("") = e3b0c442...
        assert_eq!(eh[0], 0xe3);
        assert_eq!(eh[1], 0xb0);
        let derived = derive_secret(&spec, &[0u8; 32], b"derived", &eh);
        assert_eq!(derived.len(), 32);
    }
}
