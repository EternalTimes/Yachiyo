// SPDX-License-Identifier: AGPL-3.0-only

//! SOCKS5 UDP ASSOCIATE relay session engine (RFC 1928 §7).
//!
//! Manages per-association inbound UDP socket demultiplexing, TCP control stream liveness,
//! per-target sequential rule evaluation, bounded upstream relay sessions (DIRECT, SOCKS5 UDP,
//! Trojan UDP), idle timeout expiration, and deterministic resource cleanup.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use yachiyo_core::{
    ConnMetadata, ConnectionGuard, ConnectionTracker, DiagnosticsTracker, MAX_UDP_PACKET_SIZE,
    Network, Policy, ResolvePurpose, ResolvedOutbound, Resolver, RuleEvalContext,
    ShadowsocksCipher, ShadowsocksOutboundConfig, ShadowsocksUdpSession, Socks5Auth, Socks5Dialer,
    Socks5OutboundConfig, TargetAddr, TargetHost, TrojanDialer, TrojanOutboundConfig, VlessDialer,
    VlessOutboundConfig, decode_socks5_udp_packet, encode_socks5_udp_packet,
    encode_trojan_udp_packet, encode_vless_udp_packet, read_trojan_udp_packet,
    read_vless_udp_packet, resolve_udp_target_with_resolver,
};

use crate::listener::RuntimeSnapshot;

const RELAY_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RelayKey {
    Direct,
    Socks5 {
        server: TargetAddr,
        username: Option<String>,
    },
    Trojan {
        server: TargetAddr,
        sni: Option<String>,
    },
    Shadowsocks {
        server: TargetAddr,
        cipher: ShadowsocksCipher,
    },
    Vless {
        server: TargetAddr,
        sni: Option<String>,
        target: TargetAddr,
    },
}

struct RelayHandle {
    tx: mpsc::Sender<(TargetAddr, Vec<u8>)>,
    _session_guard: ConnectionGuard,
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn same_peer_ip(a: IpAddr, b: IpAddr) -> bool {
    normalize_ip(a) == normalize_ip(b)
}

/// Runs a SOCKS5 `UDP ASSOCIATE` session bound to `udp_socket` until:
/// - the TCP control stream closes or errors,
/// - the UDP idle timeout expires with no packet activity in either direction, or
/// - `shutdown_rx` signals daemon termination.
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_association(
    meta: ConnMetadata,
    mut control_stream: TcpStream,
    client_udp_hint: TargetAddr,
    udp_socket: UdpSocket,
    config: Arc<RuntimeSnapshot>,
    udp_session_tracker: ConnectionTracker,
    diagnostics: Arc<DiagnosticsTracker>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _active_guard = diagnostics.register_connection(
        meta.conn_id,
        meta.peer_addr,
        meta.target.clone(),
        "UDP_ASSOCIATE".to_string(),
    );

    let mut client_udp_addr: Option<SocketAddr> = match client_udp_hint.to_socket_addr() {
        Some(addr)
            if !addr.ip().is_unspecified()
                && addr.port() != 0
                && same_peer_ip(addr.ip(), meta.peer_addr.ip()) =>
        {
            Some(addr)
        }
        _ => None,
    };

    let (reply_tx, mut reply_rx) = mpsc::channel::<(TargetAddr, Vec<u8>)>(RELAY_CHANNEL_CAPACITY);
    let (relay_stop_tx, relay_stop_rx) = watch::channel(false);
    let mut relays: HashMap<RelayKey, RelayHandle> = HashMap::new();
    let mut relay_tasks = JoinSet::new();

    let mut recv_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
    let mut control_buf = [0u8; 64];
    let idle_sleep = tokio::time::sleep(config.udp_idle_timeout);
    tokio::pin!(idle_sleep);

    info!(
        conn_id = meta.conn_id,
        peer = %meta.peer_addr,
        local_udp = ?udp_socket.local_addr().ok(),
        idle_secs = config.udp_idle_timeout.as_secs(),
        "started SOCKS5 UDP association"
    );

    loop {
        if *shutdown_rx.borrow() {
            debug!(
                conn_id = meta.conn_id,
                "shutdown signal received, closing UDP association"
            );
            break;
        }

        tokio::select! {
            ctrl_res = control_stream.read(&mut control_buf) => {
                match ctrl_res {
                    Ok(0) => {
                        debug!(conn_id = meta.conn_id, "SOCKS5 UDP control TCP closed (EOF)");
                    }
                    Ok(_) => {
                        debug!(conn_id = meta.conn_id, "unexpected data on SOCKS5 UDP control TCP stream, closing");
                    }
                    Err(e) => {
                        debug!(conn_id = meta.conn_id, error = %e, "SOCKS5 UDP control TCP error");
                    }
                }
                break;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    debug!(conn_id = meta.conn_id, "shutdown signal received, closing UDP association");
                    break;
                }
            }
            _ = &mut idle_sleep => {
                debug!(
                    conn_id = meta.conn_id,
                    idle_secs = config.udp_idle_timeout.as_secs(),
                    "UDP association idle timeout expired"
                );
                break;
            }
            recv_res = udp_socket.recv_from(&mut recv_buf) => {
                let (n, src_addr) = match recv_res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(conn_id = meta.conn_id, error = %e, "UDP socket recv_from error");
                        break;
                    }
                };

                if !same_peer_ip(src_addr.ip(), meta.peer_addr.ip()) {
                    debug!(
                        conn_id = meta.conn_id,
                        src = %src_addr,
                        expected_ip = %meta.peer_addr.ip(),
                        "dropping UDP packet from unauthorized peer IP"
                    );
                    continue;
                }

                match client_udp_addr {
                    Some(expected) if expected != src_addr => {
                        debug!(
                            conn_id = meta.conn_id,
                            src = %src_addr,
                            expected = %expected,
                            "dropping UDP packet from mismatched client source port"
                        );
                        continue;
                    }
                    None => {
                        client_udp_addr = Some(src_addr);
                    }
                    _ => {}
                }

                let pkt = match decode_socks5_udp_packet(&recv_buf[..n]) {
                    Ok(pkt) => pkt,
                    Err(e) => {
                        debug!(conn_id = meta.conn_id, error = %e, "dropping malformed/fragmented SOCKS5 UDP datagram");
                        continue;
                    }
                };

                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + config.udp_idle_timeout);

                let target = pkt.target;
                let payload = pkt.payload.to_vec();
                let payload_len = payload.len() as u64;

                let rule_ctx = RuleEvalContext::new(&target, Network::Udp, Some(src_addr));
                let rule_match = config
                    .rules
                    .evaluate_context(&rule_ctx, &config.resolver)
                    .await;
                debug!(
                    conn_id = meta.conn_id,
                    target = %target,
                    policy = %rule_match.policy,
                    rule = %rule_match.matched_rule,
                    bytes = payload_len,
                    "UDP datagram rule evaluated"
                );

                let resolved = match &rule_match.policy {
                    Policy::Reject | Policy::RejectDrop => continue,
                    Policy::Direct => ResolvedOutbound::Direct,
                    Policy::Outbound(name) => match config.outbounds.resolve(name) {
                        Ok(r) => r,
                        Err(e) => {
                            warn!(conn_id = meta.conn_id, outbound = %name, error = %e, "UDP outbound resolution failed");
                            continue;
                        }
                    },
                };

                let relay_key = match &resolved {
                    ResolvedOutbound::Reject | ResolvedOutbound::RejectDrop => continue,
                    ResolvedOutbound::Http(cfg) => {
                        debug!(
                            conn_id = meta.conn_id,
                            server = %cfg.server,
                            "HTTP CONNECT outbound does not support UDP relay; dropping datagram"
                        );
                        continue;
                    }
                    ResolvedOutbound::Direct => RelayKey::Direct,
                    ResolvedOutbound::Socks5(cfg) => RelayKey::Socks5 {
                        server: cfg.server.clone(),
                        username: match &cfg.auth {
                            Socks5Auth::None => None,
                            Socks5Auth::UsernamePassword { username, .. } => Some(username.clone()),
                        },
                    },
                    ResolvedOutbound::Trojan(cfg) => RelayKey::Trojan {
                        server: cfg.server.clone(),
                        sni: cfg.sni.clone(),
                    },
                    ResolvedOutbound::Shadowsocks(cfg) => RelayKey::Shadowsocks {
                        server: cfg.server.clone(),
                        cipher: cfg.cipher,
                    },
                    ResolvedOutbound::Vless(cfg) => RelayKey::Vless {
                        server: cfg.server.clone(),
                        sni: cfg.sni.clone(),
                        target: target.clone(),
                    },
                };

                let (target, payload) = if let Some(existing) = relays.get(&relay_key) {
                    if !existing.tx.is_closed() {
                        match existing.tx.try_send((target, payload)) {
                            Ok(()) => {
                                diagnostics.record_transfer(payload_len, 0);
                                continue;
                            }
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                debug!(conn_id = meta.conn_id, "UDP relay outbound queue full, dropping datagram");
                                continue;
                            }
                            Err(mpsc::error::TrySendError::Closed((t, p))) => {
                                relays.remove(&relay_key);
                                (t, p)
                            }
                        }
                    } else {
                        relays.remove(&relay_key);
                        (target, payload)
                    }
                } else {
                    (target, payload)
                };

                let Some(session_guard) = udp_session_tracker.try_acquire() else {
                    warn!(
                        conn_id = meta.conn_id,
                        limit = udp_session_tracker.limit(),
                        "max_udp_sessions limit reached, dropping UDP datagram"
                    );
                    continue;
                };

                let (tx, rx) = mpsc::channel(RELAY_CHANNEL_CAPACITY);
                if tx.try_send((target.clone(), payload)).is_err() {
                    continue;
                }
                diagnostics.record_transfer(payload_len, 0);

                let r_reply_tx = reply_tx.clone();
                let r_stop_rx = relay_stop_rx.clone();
                let connect_timeout = config.connect_timeout;
                let resolver = Arc::clone(&config.resolver);
                let conn_id = meta.conn_id;

                match resolved {
                    ResolvedOutbound::Direct => {
                        relay_tasks.spawn(async move {
                            run_direct_udp_relay(
                                conn_id,
                                rx,
                                r_reply_tx,
                                connect_timeout,
                                resolver,
                                r_stop_rx,
                            )
                            .await;
                        });
                    }
                    ResolvedOutbound::Socks5(cfg) => {
                        relay_tasks.spawn(async move {
                            run_socks5_udp_relay(
                                conn_id,
                                cfg,
                                rx,
                                r_reply_tx,
                                connect_timeout,
                                resolver,
                                r_stop_rx,
                            )
                            .await;
                        });
                    }
                    ResolvedOutbound::Trojan(cfg) => {
                        relay_tasks.spawn(async move {
                            run_trojan_udp_relay(
                                conn_id,
                                cfg,
                                target,
                                rx,
                                r_reply_tx,
                                connect_timeout,
                                resolver,
                                r_stop_rx,
                            )
                            .await;
                        });
                    }
                    ResolvedOutbound::Shadowsocks(cfg) => {
                        relay_tasks.spawn(async move {
                            run_shadowsocks_udp_relay(
                                conn_id,
                                cfg,
                                rx,
                                r_reply_tx,
                                connect_timeout,
                                resolver,
                                r_stop_rx,
                            )
                            .await;
                        });
                    }
                    ResolvedOutbound::Vless(cfg) => {
                        relay_tasks.spawn(async move {
                            run_vless_udp_relay(
                                conn_id,
                                cfg,
                                target,
                                rx,
                                r_reply_tx,
                                connect_timeout,
                                resolver,
                                r_stop_rx,
                            )
                            .await;
                        });
                    }
                    ResolvedOutbound::Reject
                    | ResolvedOutbound::RejectDrop
                    | ResolvedOutbound::Http(_) => continue,
                }

                relays.insert(
                    relay_key,
                    RelayHandle {
                        tx,
                        _session_guard: session_guard,
                    },
                );
            }
            Some((remote_target, payload)) = reply_rx.recv() => {
                let Some(client_addr) = client_udp_addr else {
                    continue;
                };
                let encoded = match encode_socks5_udp_packet(&remote_target, &payload) {
                    Ok(pkt) => pkt,
                    Err(e) => {
                        debug!(conn_id = meta.conn_id, error = %e, "failed to encode SOCKS5 UDP reply packet");
                        continue;
                    }
                };
                match udp_socket.send_to(&encoded, client_addr).await {
                    Ok(_) => {
                        diagnostics.record_transfer(0, payload.len() as u64);
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + config.udp_idle_timeout);
                    }
                    Err(e) => {
                        debug!(conn_id = meta.conn_id, client = %client_addr, error = %e, "failed to send UDP reply to client");
                    }
                }
            }
            Some(_) = relay_tasks.join_next(), if !relay_tasks.is_empty() => {
                // Reap completed relay tasks eagerly while keeping active entries clean.
                relays.retain(|_, handle| !handle.tx.is_closed());
            }
        }
    }

    let _ = relay_stop_tx.send(true);
    relays.clear();
    relay_tasks.abort_all();
    while relay_tasks.join_next().await.is_some() {}

    info!(conn_id = meta.conn_id, "SOCKS5 UDP association closed");
}

async fn run_direct_udp_relay(
    conn_id: u64,
    mut rx: mpsc::Receiver<(TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<(TargetAddr, Vec<u8>)>,
    connect_timeout: Duration,
    resolver: Arc<Resolver>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut sock_v4: Option<UdpSocket> = None;
    let mut sock_v6: Option<UdpSocket> = None;
    let mut buf_v4 = vec![0u8; MAX_UDP_PACKET_SIZE];
    let mut buf_v6 = vec![0u8; MAX_UDP_PACKET_SIZE];

    loop {
        if *stop_rx.borrow() {
            break;
        }

        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            maybe_pkt = rx.recv() => {
                let Some((target, payload)) = maybe_pkt else {
                    break;
                };
                let dest_addr = match resolve_udp_target_with_resolver(
                    &target,
                    connect_timeout,
                    &resolver,
                    ResolvePurpose::DirectTarget,
                )
                .await
                {
                    Ok(addr) => addr,
                    Err(e) => {
                        debug!(conn_id, target = %target, error = %e, "direct UDP target resolution failed");
                        continue;
                    }
                };

                let sock = if dest_addr.is_ipv4() {
                    if sock_v4.is_none() {
                        match UdpSocket::bind("0.0.0.0:0").await {
                            Ok(s) => sock_v4 = Some(s),
                            Err(e) => {
                                warn!(conn_id, error = %e, "failed to bind direct IPv4 UDP socket");
                                continue;
                            }
                        }
                    }
                    sock_v4.as_ref().expect("bound v4 socket")
                } else {
                    if sock_v6.is_none() {
                        match UdpSocket::bind("[::]:0").await {
                            Ok(s) => sock_v6 = Some(s),
                            Err(e) => {
                                warn!(conn_id, error = %e, "failed to bind direct IPv6 UDP socket");
                                continue;
                            }
                        }
                    }
                    sock_v6.as_ref().expect("bound v6 socket")
                };

                if let Err(e) = sock.send_to(&payload, dest_addr).await {
                    debug!(conn_id, dest = %dest_addr, error = %e, "direct UDP send_to failed");
                }
            }
            recv_v4 = async {
                match &sock_v4 {
                    Some(s) => s.recv_from(&mut buf_v4).await,
                    None => std::future::pending().await,
                }
            } => {
                match recv_v4 {
                    Ok((n, src)) => {
                        if reply_tx.send((TargetAddr::from(src), buf_v4[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(conn_id, error = %e, "direct IPv4 UDP recv_from failed");
                        break;
                    }
                }
            }
            recv_v6 = async {
                match &sock_v6 {
                    Some(s) => s.recv_from(&mut buf_v6).await,
                    None => std::future::pending().await,
                }
            } => {
                match recv_v6 {
                    Ok((n, src)) => {
                        if reply_tx.send((TargetAddr::from(src), buf_v6[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(conn_id, error = %e, "direct IPv6 UDP recv_from failed");
                        break;
                    }
                }
            }
        }
    }
}

async fn run_socks5_udp_relay(
    conn_id: u64,
    cfg: Socks5OutboundConfig,
    mut rx: mpsc::Receiver<(TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<(TargetAddr, Vec<u8>)>,
    connect_timeout: Duration,
    resolver: Arc<Resolver>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut assoc = match Socks5Dialer::associate_udp_with_resolver(&cfg, connect_timeout, resolver)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            warn!(conn_id, server = %cfg.server, error = %e, "upstream SOCKS5 UDP ASSOCIATE failed");
            return;
        }
    };

    let bind_addr = if assoc.relay_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let udp_sock = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            warn!(conn_id, error = %e, "failed to bind local UDP socket for upstream SOCKS5 relay");
            return;
        }
    };

    let mut recv_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
    let mut ctrl_buf = [0u8; 32];

    loop {
        if *stop_rx.borrow() {
            break;
        }

        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            ctrl_res = assoc.control_stream.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => {
                        debug!(conn_id, server = %cfg.server, "upstream SOCKS5 UDP control connection closed");
                        break;
                    }
                    Ok(_) => {}
                }
            }
            maybe_pkt = rx.recv() => {
                let Some((target, payload)) = maybe_pkt else {
                    break;
                };
                match encode_socks5_udp_packet(&target, &payload) {
                    Ok(frame) => {
                        if let Err(e) = udp_sock.send_to(&frame, assoc.relay_addr).await {
                            debug!(conn_id, relay = %assoc.relay_addr, error = %e, "upstream SOCKS5 UDP send_to failed");
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(conn_id, error = %e, "failed to encode upstream SOCKS5 UDP datagram");
                    }
                }
            }
            recv_res = udp_sock.recv_from(&mut recv_buf) => {
                match recv_res {
                    Ok((n, src)) => {
                        if src != assoc.relay_addr {
                            continue;
                        }
                        match decode_socks5_udp_packet(&recv_buf[..n]) {
                            Ok(pkt) => {
                                if reply_tx.send((pkt.target, pkt.payload.to_vec())).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                debug!(conn_id, error = %e, "failed to decode upstream SOCKS5 UDP reply");
                            }
                        }
                    }
                    Err(e) => {
                        debug!(conn_id, error = %e, "upstream SOCKS5 UDP recv_from failed");
                        break;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_trojan_udp_relay(
    conn_id: u64,
    cfg: TrojanOutboundConfig,
    first_target: TargetAddr,
    mut rx: mpsc::Receiver<(TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<(TargetAddr, Vec<u8>)>,
    connect_timeout: Duration,
    resolver: Arc<Resolver>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let handshake_target = match &first_target.host {
        TargetHost::Domain(_) | TargetHost::Ip(_) => first_target,
    };
    let tls_stream = match TrojanDialer::dial_udp_with_resolver(
        &cfg,
        &handshake_target,
        connect_timeout,
        resolver,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            warn!(conn_id, server = %cfg.server, error = %e, "upstream Trojan UDP dial failed");
            return;
        }
    };

    let (mut tls_rd, mut tls_wr) = tokio::io::split(tls_stream);

    loop {
        if *stop_rx.borrow() {
            break;
        }

        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            maybe_pkt = rx.recv() => {
                let Some((target, payload)) = maybe_pkt else {
                    break;
                };
                match encode_trojan_udp_packet(&target, &payload) {
                    Ok(frame) => {
                        if let Err(e) = tls_wr.write_all(&frame).await {
                            debug!(conn_id, server = %cfg.server, error = %e, "Trojan UDP write failed");
                            break;
                        }
                        if let Err(e) = tls_wr.flush().await {
                            debug!(conn_id, server = %cfg.server, error = %e, "Trojan UDP flush failed");
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(conn_id, error = %e, "failed to encode Trojan UDP packet");
                    }
                }
            }
            read_res = read_trojan_udp_packet(&mut tls_rd) => {
                match read_res {
                    Ok(Some((src_target, payload))) => {
                        if reply_tx.send((src_target, payload)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        debug!(conn_id, server = %cfg.server, "Trojan UDP stream closed by remote");
                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                        debug!(conn_id, server = %cfg.server, "Trojan UDP stream EOF");
                        break;
                    }
                    Err(e) => {
                        debug!(conn_id, server = %cfg.server, error = %e, "Trojan UDP read failed");
                        break;
                    }
                }
            }
        }
    }

    let _ = tls_wr.shutdown().await;
}

async fn run_shadowsocks_udp_relay(
    conn_id: u64,
    cfg: ShadowsocksOutboundConfig,
    mut rx: mpsc::Receiver<(TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<(TargetAddr, Vec<u8>)>,
    connect_timeout: Duration,
    resolver: Arc<Resolver>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let session = match ShadowsocksUdpSession::connect(cfg.clone(), connect_timeout, resolver).await
    {
        Ok(s) => s,
        Err(e) => {
            warn!(conn_id, server = %cfg.server, error = %e, "upstream Shadowsocks UDP session setup failed");
            return;
        }
    };

    let mut recv_buf = vec![0u8; MAX_UDP_PACKET_SIZE];

    loop {
        if *stop_rx.borrow() {
            break;
        }

        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            maybe_pkt = rx.recv() => {
                let Some((target, payload)) = maybe_pkt else {
                    break;
                };
                if let Err(e) = session.send_to(&target, &payload).await {
                    debug!(conn_id, server = %cfg.server, error = %e, "Shadowsocks UDP send failed");
                }
            }
            recv_res = session.recv_from(&mut recv_buf) => {
                match recv_res {
                    Ok((src_target, payload)) => {
                        if reply_tx.send((src_target, payload)).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(conn_id, server = %cfg.server, error = %e, "Shadowsocks UDP recv/decrypt failed");
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_vless_udp_relay(
    conn_id: u64,
    cfg: VlessOutboundConfig,
    bound_target: TargetAddr,
    mut rx: mpsc::Receiver<(TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<(TargetAddr, Vec<u8>)>,
    connect_timeout: Duration,
    resolver: Arc<Resolver>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let stream =
        match VlessDialer::dial_udp_with_resolver(&cfg, &bound_target, connect_timeout, resolver)
            .await
        {
            Ok(s) => s,
            Err(e) => {
                warn!(conn_id, server = %cfg.server, error = %e, "upstream VLESS UDP dial failed");
                return;
            }
        };

    let (mut rd, mut wr) = tokio::io::split(stream);

    loop {
        if *stop_rx.borrow() {
            break;
        }

        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            maybe_pkt = rx.recv() => {
                let Some((_target, payload)) = maybe_pkt else {
                    break;
                };
                match encode_vless_udp_packet(&payload) {
                    Ok(frame) => {
                        if let Err(e) = wr.write_all(&frame).await {
                            debug!(conn_id, server = %cfg.server, error = %e, "VLESS UDP write failed");
                            break;
                        }
                        if let Err(e) = wr.flush().await {
                            debug!(conn_id, server = %cfg.server, error = %e, "VLESS UDP flush failed");
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(conn_id, error = %e, "failed to encode VLESS UDP packet");
                    }
                }
            }
            read_res = read_vless_udp_packet(&mut rd) => {
                match read_res {
                    Ok(Some(payload)) => {
                        if reply_tx.send((bound_target.clone(), payload)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        debug!(conn_id, server = %cfg.server, "VLESS UDP stream closed by remote");
                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                        debug!(conn_id, server = %cfg.server, "VLESS UDP stream EOF");
                        break;
                    }
                    Err(e) => {
                        debug!(conn_id, server = %cfg.server, error = %e, "VLESS UDP read failed");
                        break;
                    }
                }
            }
        }
    }

    let _ = wr.shutdown().await;
}
