// SPDX-License-Identifier: AGPL-3.0-only

//! Pure-Rust RFC 6455 WebSocket client transport (`transport: { type: ws }`).
//!
//! Designed as an orthogonal transport layer composable beneath proxy protocols such as
//! VLESS and Trojan (over TLS 1.3 or plain streams). Uses `ring` for CSPRNG masking/key
//! generation and SHA-1 `Sec-WebSocket-Accept` verification with zero extra crate dependencies.

use std::collections::BTreeMap;
use std::io::{Error, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};

use ring::digest::{Context as DigestContext, SHA1_FOR_LEGACY_USE_ONLY};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;

use crate::http_outbound::encode_base64;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_WS_WRITE_CHUNK: usize = 32 * 1024;
const MAX_WS_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

/// Validated RFC 6455 WebSocket client transport configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsTransportConfig {
    /// Request target path (must start with `/`, e.g. `/ws`).
    pub path: String,
    /// Optional HTTP `Host` header override (defaults to SNI or server host).
    pub host: Option<String>,
    /// Optional additional HTTP upgrade headers.
    pub headers: BTreeMap<String, String>,
}

impl WsTransportConfig {
    /// Validates and constructs a [`WsTransportConfig`], rejecting CRLF/NUL injection
    /// and reserved WebSocket upgrade header collisions.
    pub fn new(
        path: String,
        host: Option<String>,
        headers: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        if path.is_empty() || !path.starts_with('/') {
            return Err("WebSocket path must start with '/'".to_string());
        }
        if contains_ctl_or_space(&path) {
            return Err("WebSocket path cannot contain CR, LF, NUL, or whitespace".to_string());
        }
        if let Some(ref h) = host {
            if h.is_empty() || contains_crlf_or_nul(h) {
                return Err(
                    "WebSocket host header cannot be empty or contain CR/LF/NUL".to_string()
                );
            }
        }
        for (k, v) in &headers {
            if k.is_empty() || !is_valid_http_header_name(k) {
                return Err(format!("invalid WebSocket header name '{k}'"));
            }
            if contains_crlf_or_nul(v) {
                return Err(format!(
                    "WebSocket header '{k}' value cannot contain CR, LF, or NUL"
                ));
            }
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host"
                    | "upgrade"
                    | "connection"
                    | "sec-websocket-key"
                    | "sec-websocket-version"
                    | "sec-websocket-accept"
            ) {
                return Err(format!(
                    "WebSocket header '{k}' is managed by the transport and cannot be overridden via headers"
                ));
            }
        }
        Ok(Self {
            path,
            host,
            headers,
        })
    }
}

fn contains_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

fn contains_ctl_or_space(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7F)
}

fn is_valid_http_header_name(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Computes `Sec-WebSocket-Accept` per RFC 6455 §4.2.2:
/// `base64(SHA-1(key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`.
pub fn compute_websocket_accept(sec_websocket_key: &str) -> String {
    let mut ctx = DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(sec_websocket_key.as_bytes());
    ctx.update(WS_GUID.as_bytes());
    let digest = ctx.finish();
    encode_base64(digest.as_ref())
}

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| Error::other("system CSPRNG failure in WebSocket transport"))
}

fn encode_masked_client_frame(opcode: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let mut mask = [0u8; 4];
    fill_random(&mut mask)?;

    let len = payload.len();
    let header_len = if len <= 125 {
        6
    } else if len <= 65_535 {
        8
    } else {
        14
    };
    let mut out = Vec::with_capacity(header_len + len);
    out.push(0x80 | (opcode & 0x0F)); // FIN = 1
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (idx, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[idx & 3]);
    }
    Ok(out)
}

/// Bidirectional RFC 6455 WebSocket stream over any async transport `S` (typically TLS).
pub struct WsStream<S> {
    inner: S,
    // Read path
    raw_buf: Vec<u8>,
    raw_pos: usize,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    // Write path
    ctrl_write_buf: Vec<u8>,
    ctrl_write_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_plain_len: usize,
    close_queued: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> WsStream<S> {
    /// Performs the RFC 6455 HTTP/1.1 Upgrade handshake over `inner` within `deadline`.
    pub async fn connect(
        mut inner: S,
        cfg: &WsTransportConfig,
        default_host: &str,
        deadline: Instant,
    ) -> Result<Self, Error> {
        let mut nonce = [0u8; 16];
        fill_random(&mut nonce)?;
        let ws_key = encode_base64(&nonce);
        let expected_accept = compute_websocket_accept(&ws_key);

        let host_hdr = cfg.host.as_deref().unwrap_or(default_host);
        if host_hdr.is_empty() || contains_crlf_or_nul(host_hdr) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid WebSocket Host header",
            ));
        }

        let mut req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n",
            cfg.path, host_hdr, ws_key
        );
        for (k, v) in &cfg.headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        tokio::time::timeout_at(deadline, inner.write_all(req.as_bytes()))
            .await
            .map_err(|_| {
                Error::new(ErrorKind::TimedOut, "WebSocket handshake write timed out")
            })??;
        tokio::time::timeout_at(deadline, inner.flush())
            .await
            .map_err(|_| {
                Error::new(ErrorKind::TimedOut, "WebSocket handshake flush timed out")
            })??;

        let mut resp_buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            if let Some(idx) = find_header_end(&resp_buf) {
                break idx;
            }
            if resp_buf.len() >= MAX_HTTP_RESPONSE_BYTES {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "WebSocket handshake HTTP response exceeded 16 KiB limit",
                ));
            }
            let n = tokio::time::timeout_at(deadline, inner.read(&mut tmp))
                .await
                .map_err(|_| {
                    Error::new(ErrorKind::TimedOut, "WebSocket handshake read timed out")
                })??;
            if n == 0 {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF during WebSocket handshake",
                ));
            }
            resp_buf.extend_from_slice(&tmp[..n]);
        };

        let header_bytes = &resp_buf[..header_end];
        let residual = resp_buf[header_end + 4..].to_vec();
        validate_ws_upgrade_response(header_bytes, &expected_accept)?;

        Ok(Self {
            inner,
            raw_buf: residual,
            raw_pos: 0,
            plain_buf: Vec::new(),
            plain_pos: 0,
            read_eof: false,
            ctrl_write_buf: Vec::new(),
            ctrl_write_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            pending_plain_len: 0,
            close_queued: false,
        })
    }

    fn compact_raw_buf(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos >= self.raw_buf.len() {
                self.raw_buf.clear();
            } else if self.raw_pos >= 4096 {
                self.raw_buf.drain(..self.raw_pos);
            } else {
                return;
            }
            self.raw_pos = 0;
        }
    }

    fn poll_flush_ctrl(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        while self.ctrl_write_pos < self.ctrl_write_buf.len() {
            let n = match Pin::new(&mut self.inner)
                .poll_write(cx, &self.ctrl_write_buf[self.ctrl_write_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(Error::new(
                        ErrorKind::WriteZero,
                        "failed to write WebSocket control frame",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.ctrl_write_pos += n;
        }
        self.ctrl_write_buf.clear();
        self.ctrl_write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_flush_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        while self.write_pos < self.write_buf.len() {
            let n =
                match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(Error::new(
                            ErrorKind::WriteZero,
                            "failed to write WebSocket data frame",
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

    /// Tries to parse one complete RFC 6455 frame from `raw_buf[raw_pos..]`.
    /// Returns `Ok(Some((opcode, payload)))`, `Ok(None)` if more bytes are needed, or `Err`.
    fn try_decode_frame(&mut self) -> Result<Option<(u8, Vec<u8>)>, Error> {
        let avail = &self.raw_buf[self.raw_pos..];
        if avail.len() < 2 {
            return Ok(None);
        }
        let b0 = avail[0];
        let b1 = avail[1];
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        if masked {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "RFC 6455 violation: received masked WebSocket frame from server",
            ));
        }

        let len7 = (b1 & 0x7F) as usize;
        let (header_len, payload_len) = if len7 <= 125 {
            (2usize, len7)
        } else if len7 == 126 {
            if avail.len() < 4 {
                return Ok(None);
            }
            (4usize, u16::from_be_bytes([avail[2], avail[3]]) as usize)
        } else {
            if avail.len() < 10 {
                return Ok(None);
            }
            let len64 = u64::from_be_bytes(avail[2..10].try_into().unwrap());
            if len64 > MAX_WS_FRAME_PAYLOAD as u64 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("WebSocket frame payload length {len64} exceeds limit"),
                ));
            }
            (10usize, len64 as usize)
        };

        if payload_len > MAX_WS_FRAME_PAYLOAD {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("WebSocket frame payload length {payload_len} exceeds limit"),
            ));
        }

        let total_len = header_len + payload_len;
        if avail.len() < total_len {
            return Ok(None);
        }

        let payload = avail[header_len..total_len].to_vec();
        self.raw_pos += total_len;
        self.compact_raw_buf();
        Ok(Some((opcode, payload)))
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn validate_ws_upgrade_response(header_bytes: &[u8], expected_accept: &str) -> Result<(), Error> {
    let text = std::str::from_utf8(header_bytes).map_err(|_| {
        Error::new(
            ErrorKind::InvalidData,
            "non-UTF8 WebSocket HTTP upgrade response",
        )
    })?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidData,
            "empty WebSocket HTTP upgrade response",
        )
    })?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status = parts.next().unwrap_or("");
    if !version.eq_ignore_ascii_case("HTTP/1.1") || status != "101" {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("WebSocket upgrade failed with status line: {status_line}"),
        ));
    }

    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut accept_ok = false;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name = name.trim();
            let val = val.trim();
            if name.eq_ignore_ascii_case("upgrade") && val.eq_ignore_ascii_case("websocket") {
                has_upgrade = true;
            } else if name.eq_ignore_ascii_case("connection")
                && val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_connection = true;
            } else if name.eq_ignore_ascii_case("sec-websocket-accept") && val == expected_accept {
                accept_ok = true;
            }
        }
    }

    if !has_upgrade || !has_connection || !accept_ok {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "WebSocket 101 response missing required Upgrade/Connection/Sec-WebSocket-Accept headers",
        ));
    }
    Ok(())
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), Error>> {
        let this = self.get_mut();

        loop {
            // Flush any pending Pong control frames opportunistically
            if !this.ctrl_write_buf.is_empty() {
                let _ = this.poll_flush_ctrl(cx)?;
            }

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

            match this.try_decode_frame()? {
                Some((OPCODE_BINARY | OPCODE_TEXT | OPCODE_CONTINUATION, payload)) => {
                    if !payload.is_empty() {
                        this.plain_buf = payload;
                        this.plain_pos = 0;
                    }
                    continue;
                }
                Some((OPCODE_PING, payload)) => {
                    let pong = encode_masked_client_frame(OPCODE_PONG, &payload)?;
                    this.ctrl_write_buf.extend_from_slice(&pong);
                    let _ = this.poll_flush_ctrl(cx)?;
                    continue;
                }
                Some((OPCODE_PONG, _)) => {
                    continue;
                }
                Some((OPCODE_CLOSE, _)) => {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Some((other, _)) => {
                    return Poll::Ready(Err(Error::new(
                        ErrorKind::InvalidData,
                        format!("unsupported WebSocket opcode 0x{other:x}"),
                    )));
                }
                None => {}
            }

            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        if this.raw_pos < this.raw_buf.len() {
                            return Poll::Ready(Err(Error::new(
                                ErrorKind::UnexpectedEof,
                                "unexpected EOF in middle of WebSocket frame",
                            )));
                        }
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_buf.extend_from_slice(&tmp[..n]);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Error>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.poll_flush_ctrl(cx)?.is_pending() {
            return Poll::Pending;
        }

        if this.pending_plain_len == 0 {
            let to_send = buf.len().min(MAX_WS_WRITE_CHUNK);
            this.write_buf = encode_masked_client_frame(OPCODE_BINARY, &buf[..to_send])?;
            this.write_pos = 0;
            this.pending_plain_len = to_send;
        }

        if this.poll_flush_data(cx)?.is_pending() {
            return Poll::Pending;
        }

        let sent = this.pending_plain_len;
        this.pending_plain_len = 0;
        Poll::Ready(Ok(sent))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let this = self.get_mut();
        if this.poll_flush_ctrl(cx)?.is_pending() {
            return Poll::Pending;
        }
        if this.poll_flush_data(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let this = self.get_mut();
        if this.poll_flush_ctrl(cx)?.is_pending() {
            return Poll::Pending;
        }
        if this.poll_flush_data(cx)?.is_pending() {
            return Poll::Pending;
        }
        if !this.close_queued {
            let close_frame = encode_masked_client_frame(OPCODE_CLOSE, &1000u16.to_be_bytes())?;
            this.ctrl_write_buf.extend_from_slice(&close_frame);
            this.close_queued = true;
        }
        if this.poll_flush_ctrl(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6455_websocket_accept_vector() {
        // Official RFC 6455 §1.3 test vector
        assert_eq!(
            compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn test_ws_config_rejects_crlf_and_reserved_headers() {
        assert!(
            WsTransportConfig::new(
                "/ws".into(),
                Some("cdn.example.org".into()),
                BTreeMap::new()
            )
            .is_ok()
        );
        assert!(WsTransportConfig::new("no-leading-slash".into(), None, BTreeMap::new()).is_err());
        assert!(WsTransportConfig::new("/ws\r\nX-Bad: 1".into(), None, BTreeMap::new()).is_err());
        assert!(
            WsTransportConfig::new(
                "/ws".into(),
                Some("a.com\r\nEvil: 1".into()),
                BTreeMap::new()
            )
            .is_err()
        );

        let mut bad_hdrs = BTreeMap::new();
        bad_hdrs.insert("Sec-WebSocket-Key".to_string(), "override".to_string());
        assert!(WsTransportConfig::new("/ws".into(), None, bad_hdrs).is_err());
    }
}
