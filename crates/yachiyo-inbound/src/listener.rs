// SPDX-License-Identifier: AGPL-3.0-only

//! Inbound multi-listener orchestrator, concurrency limiter (1024), and connection lifecycle manager.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use yachiyo_core::{
    ConnMetadata, ConnectionGuard, ConnectionTracker, DEFAULT_MAX_UDP_SESSIONS,
    DEFAULT_UDP_IDLE_TIMEOUT, DiagnosticsTracker, HttpDialer, InboundKind, Network,
    OutboundRegistry, OutboundStream, Policy, ResolvePurpose, ResolvedOutbound, Resolver,
    RuleEvalContext, RuleSet, ShadowsocksDialer, Socks5Dialer, TargetAddr, TrojanDialer,
    VlessDialer, copy_bidirectional_with_idle_timeout, dial_direct_with_resolver,
};

use crate::http::{self, HttpInboundRequest, HttpParseError};
use crate::sniffer::{self, Protocol, SniffError};
use crate::socks5::{self, Socks5Command, Socks5Error};
use crate::udp_relay;

/// Internal error during inbound handshake phase.
#[derive(Debug, thiserror::Error)]
enum HandshakeError {
    #[error("sniff error: {0}")]
    Sniff(#[from] SniffError),
    #[error("socks5 error: {0}")]
    Socks5(#[from] Socks5Error),
    #[error("http error: {0}")]
    Http(#[from] HttpParseError),
}

/// Inbound server configuration.
#[derive(Debug, Clone)]
pub struct InboundConfig {
    /// Mixed endpoint address (demuxes SOCKS5 vs HTTP CONNECT by first byte).
    pub mixed_addr: Option<SocketAddr>,
    /// Dedicated SOCKS5 endpoint address.
    pub socks_addr: Option<SocketAddr>,
    /// Dedicated HTTP CONNECT endpoint address.
    pub http_addr: Option<SocketAddr>,
    /// Inbound handshake timeout budget (10 seconds default).
    pub handshake_timeout: Duration,
    /// Outbound direct connect timeout budget (10 seconds default).
    pub connect_timeout: Duration,
    /// Bidirectional forwarding idle timeout (300 seconds default).
    pub idle_timeout: Duration,
    /// UDP association idle timeout (60 seconds default).
    pub udp_idle_timeout: Duration,
    /// Maximum concurrent upstream UDP relay sessions (1024 default).
    pub max_udp_sessions: usize,
    /// Independent DNS resolver (defaults to OS system resolver when `dns:` is omitted).
    pub resolver: Arc<Resolver>,
    /// Ordered rule set for connection policy evaluation.
    pub rules: Arc<RuleSet>,
    /// Named outbound registry (e.g. SOCKS5 upstream nodes).
    pub outbounds: Arc<OutboundRegistry>,
    /// Configuration generation active for this listener.
    pub config_generation: u64,
}

/// Immutable runtime configuration snapshot captured per accepted connection.
#[derive(Debug, Clone)]
pub struct RuntimeSnapshot {
    /// Inbound handshake timeout budget.
    pub handshake_timeout: Duration,
    /// Outbound dial timeout budget.
    pub connect_timeout: Duration,
    /// Bidirectional forwarding idle timeout.
    pub idle_timeout: Duration,
    /// UDP association idle timeout.
    pub udp_idle_timeout: Duration,
    /// Independent DNS resolver for this snapshot generation.
    pub resolver: Arc<Resolver>,
    /// Ordered rule set for connection policy evaluation.
    pub rules: Arc<RuleSet>,
    /// Named outbound registry (e.g. SOCKS5 upstream nodes).
    pub outbounds: Arc<OutboundRegistry>,
    /// Monotonically increasing configuration generation.
    pub config_generation: u64,
}

impl From<&InboundConfig> for RuntimeSnapshot {
    fn from(config: &InboundConfig) -> Self {
        Self {
            handshake_timeout: config.handshake_timeout,
            connect_timeout: config.connect_timeout,
            idle_timeout: config.idle_timeout,
            udp_idle_timeout: config.udp_idle_timeout,
            resolver: Arc::clone(&config.resolver),
            rules: Arc::clone(&config.rules),
            outbounds: Arc::clone(&config.outbounds),
            config_generation: config.config_generation,
        }
    }
}

impl Default for InboundConfig {
    fn default() -> Self {
        Self {
            mixed_addr: Some(SocketAddr::from(([127, 0, 0, 1], 18484))),
            socks_addr: None,
            http_addr: None,
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_udp_sessions: DEFAULT_MAX_UDP_SESSIONS,
            resolver: Resolver::system_default(),
            rules: Arc::new(RuleSet::default_direct()),
            outbounds: Arc::new(OutboundRegistry::new()),
            config_generation: 0,
        }
    }
}

/// Distinguishes the protocol handling mode of an accepted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerKind {
    /// Mixed mode demultiplexing by first byte.
    Mixed,
    /// Dedicated SOCKS5 mode.
    Socks5,
    /// Dedicated HTTP CONNECT mode.
    Http,
}

/// Helper future that polls two futures simultaneously without requiring macros or external crates.
struct EitherFuture<F1, F2> {
    f1: F1,
    f2: F2,
}

impl<F1, F2, T1, T2> Future for EitherFuture<F1, F2>
where
    F1: Future<Output = T1> + Unpin,
    F2: Future<Output = T2> + Unpin,
{
    type Output = Result<T1, T2>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Poll::Ready(val) = Pin::new(&mut self.f1).poll(cx) {
            return Poll::Ready(Ok(val));
        }
        if let Poll::Ready(val) = Pin::new(&mut self.f2).poll(cx) {
            return Poll::Ready(Err(val));
        }
        Poll::Pending
    }
}

/// Inbound listener engine holding bound sockets.
#[derive(Debug)]
pub struct InboundListener {
    listeners: Vec<(ListenerKind, TcpListener)>,
    snapshot_tx: watch::Sender<Arc<RuntimeSnapshot>>,
    tracker: ConnectionTracker,
    udp_session_tracker: ConnectionTracker,
    diagnostics: Arc<DiagnosticsTracker>,
}

impl InboundListener {
    /// Binds all configured socket addresses.
    ///
    /// Fails immediately if any address cannot be bound, or if no addresses were configured.
    pub async fn bind(
        config: InboundConfig,
        tracker: ConnectionTracker,
    ) -> Result<Self, std::io::Error> {
        let mut listeners = Vec::new();

        if let Some(addr) = config.mixed_addr {
            let listener = TcpListener::bind(addr).await?;
            info!(kind = ?ListenerKind::Mixed, addr = %listener.local_addr()?, "bound inbound listener");
            listeners.push((ListenerKind::Mixed, listener));
        }

        if let Some(addr) = config.socks_addr {
            let listener = TcpListener::bind(addr).await?;
            info!(kind = ?ListenerKind::Socks5, addr = %listener.local_addr()?, "bound inbound listener");
            listeners.push((ListenerKind::Socks5, listener));
        }

        if let Some(addr) = config.http_addr {
            let listener = TcpListener::bind(addr).await?;
            info!(kind = ?ListenerKind::Http, addr = %listener.local_addr()?, "bound inbound listener");
            listeners.push((ListenerKind::Http, listener));
        }

        if listeners.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no inbound listener addresses configured",
            ));
        }

        let diagnostics = DiagnosticsTracker::new(tracker.limit());
        diagnostics.set_config_generation(config.config_generation);
        for (kind, l) in &listeners {
            if let Ok(addr) = l.local_addr() {
                diagnostics.add_listener(format!("{addr} ({kind:?})"));
            }
        }

        let (snapshot_tx, _) = watch::channel(Arc::new(RuntimeSnapshot::from(&config)));
        let udp_session_tracker = ConnectionTracker::new(config.max_udp_sessions);

        Ok(Self {
            listeners,
            snapshot_tx,
            tracker,
            udp_session_tracker,
            diagnostics,
        })
    }

    /// Returns a reference to the status and diagnostics tracker.
    pub fn diagnostics(&self) -> Arc<DiagnosticsTracker> {
        Arc::clone(&self.diagnostics)
    }

    /// Replaces the diagnostics tracker on this listener with a custom instance.
    pub fn with_diagnostics(mut self, diagnostics: Arc<DiagnosticsTracker>) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    /// Sets the diagnostics tracker on this listener.
    pub fn set_diagnostics(&mut self, diagnostics: Arc<DiagnosticsTracker>) {
        self.diagnostics = diagnostics;
    }

    /// Returns a handle for publishing updated runtime configuration snapshots.
    pub fn snapshot_tx(&self) -> watch::Sender<Arc<RuntimeSnapshot>> {
        self.snapshot_tx.clone()
    }

    /// Returns the local addresses of all active listeners.
    pub fn local_addrs(&self) -> Vec<(ListenerKind, SocketAddr)> {
        self.listeners
            .iter()
            .filter_map(|(kind, l)| l.local_addr().ok().map(|addr| (*kind, addr)))
            .collect()
    }

    /// Runs all listener accept loops until `shutdown_rx` receives `true`.
    pub async fn run(self, shutdown_rx: watch::Receiver<bool>) -> Result<(), std::io::Error> {
        let mut join_set = JoinSet::new();

        for (kind, listener) in self.listeners {
            let rx = shutdown_rx.clone();
            let snapshot_rx = self.snapshot_tx.subscribe();
            let tracker = self.tracker.clone();
            let udp_session_tracker = self.udp_session_tracker.clone();
            let diagnostics = Arc::clone(&self.diagnostics);

            join_set.spawn(async move {
                accept_loop(
                    kind,
                    listener,
                    snapshot_rx,
                    tracker,
                    udp_session_tracker,
                    diagnostics,
                    rx,
                )
                .await;
            });
        }

        // Wait for all accept loops to terminate (triggered by shutdown_rx)
        while let Some(res) = join_set.join_next().await {
            if let Err(e) = res {
                error!(error = %e, "listener task panicked or was cancelled");
            }
        }

        info!("all inbound listener accept loops terminated");
        Ok(())
    }
}

/// Accept loop for a single listener socket.
async fn accept_loop(
    kind: ListenerKind,
    listener: TcpListener,
    snapshot_rx: watch::Receiver<Arc<RuntimeSnapshot>>,
    tracker: ConnectionTracker,
    udp_session_tracker: ConnectionTracker,
    diagnostics: Arc<DiagnosticsTracker>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        // Fast-path: check if shutdown was already triggered
        if *shutdown_rx.borrow() {
            debug!(kind = ?kind, "shutdown signal detected, exiting accept loop");
            break;
        }

        let select_res = {
            let accept_fut = std::pin::pin!(listener.accept());
            let changed_fut = std::pin::pin!(shutdown_rx.changed());
            let select_fut = EitherFuture {
                f1: accept_fut,
                f2: changed_fut,
            };
            select_fut.await
        };

        match select_res {
            Ok(Ok((stream, peer_addr))) => {
                // Concurrency Limit Check: non-blocking attempt to acquire slot
                let guard = match tracker.try_acquire() {
                    Some(g) => g,
                    None => {
                        warn!(
                            kind = ?kind,
                            peer = %peer_addr,
                            limit = tracker.limit(),
                            active = tracker.active_count(),
                            "connection limit exceeded, immediately rejecting incoming connection"
                        );
                        // Dropping stream immediately closes the socket without stalling loop
                        drop(stream);
                        continue;
                    }
                };

                let conn_snapshot = snapshot_rx.borrow().clone();
                let conn_diagnostics = Arc::clone(&diagnostics);
                let conn_udp_tracker = udp_session_tracker.clone();
                let conn_shutdown_rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    handle_inbound_connection(
                        kind,
                        stream,
                        peer_addr,
                        conn_snapshot,
                        guard,
                        conn_udp_tracker,
                        conn_diagnostics,
                        conn_shutdown_rx,
                    )
                    .await;
                });
            }
            Ok(Err(e)) => {
                warn!(kind = ?kind, error = %e, "failed to accept TCP connection");
            }
            Err(_) => {
                // shutdown_rx.changed() fired
                if *shutdown_rx.borrow() {
                    debug!(kind = ?kind, "shutdown signal received, closing listener");
                    break;
                }
            }
        }
    }
}

enum HandshakeOutcome {
    TcpConnect {
        protocol: Protocol,
        target: TargetAddr,
        initial_data: Option<Vec<u8>>,
        send_connect_reply: bool,
    },
    Socks5UdpAssociate {
        client_hint: TargetAddr,
    },
}

/// Helper function to execute the protocol handshake and target parsing.
async fn perform_handshake(
    kind: ListenerKind,
    stream: &mut TcpStream,
    peer_addr: SocketAddr,
    config: &RuntimeSnapshot,
) -> Result<Option<HandshakeOutcome>, HandshakeError> {
    let protocol = match kind {
        ListenerKind::Socks5 => Protocol::Socks5,
        ListenerKind::Http => Protocol::HttpConnect,
        ListenerKind::Mixed => {
            match sniffer::sniff_protocol(stream, config.handshake_timeout).await? {
                Protocol::CleanClose => {
                    debug!(peer = %peer_addr, "clean EOF / health probe on mixed port");
                    return Ok(None);
                }
                proto => proto,
            }
        }
    };

    match protocol {
        Protocol::Socks5 => {
            let req = socks5::handshake_and_parse_request(stream).await?;
            match req.command {
                Socks5Command::Connect => Ok(Some(HandshakeOutcome::TcpConnect {
                    protocol,
                    target: req.target,
                    initial_data: None,
                    send_connect_reply: true,
                })),
                Socks5Command::UdpAssociate => Ok(Some(HandshakeOutcome::Socks5UdpAssociate {
                    client_hint: req.target,
                })),
            }
        }
        Protocol::HttpConnect => match http::handshake_and_parse_inbound(stream).await? {
            HttpInboundRequest::Connect(req) => {
                let initial = if req.pipelined_payload.is_empty() {
                    None
                } else {
                    Some(req.pipelined_payload)
                };
                Ok(Some(HandshakeOutcome::TcpConnect {
                    protocol,
                    target: req.target,
                    initial_data: initial,
                    send_connect_reply: true,
                }))
            }
            HttpInboundRequest::PlainForward(req) => Ok(Some(HandshakeOutcome::TcpConnect {
                protocol,
                target: req.target,
                initial_data: Some(req.forwarded_bytes),
                send_connect_reply: false,
            })),
        },
        Protocol::CleanClose => Ok(None),
    }
}

/// Orchestrates the 4-phase lifecycle of an accepted connection.
#[allow(clippy::too_many_arguments)]
async fn handle_inbound_connection(
    kind: ListenerKind,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<RuntimeSnapshot>,
    _guard: ConnectionGuard,
    udp_session_tracker: ConnectionTracker,
    diagnostics: Arc<DiagnosticsTracker>,
    shutdown_rx: watch::Receiver<bool>,
) {
    // Phase 1: Inbound Handshake & Target Extraction (bounded by handshake_timeout)
    let handshake_fut = perform_handshake(kind, &mut stream, peer_addr, &config);

    let outcome = match tokio::time::timeout(config.handshake_timeout, handshake_fut).await {
        Ok(Ok(Some(outcome))) => outcome,
        Ok(Ok(None)) => return, // Clean health probe EOF without error
        Ok(Err(e)) => {
            debug!(peer = %peer_addr, error = %e, "handshake parsing failed or connection aborted");
            return;
        }
        Err(_) => {
            warn!(peer = %peer_addr, timeout_secs = config.handshake_timeout.as_secs(), "handshake timed out");
            return;
        }
    };

    let inbound_kind = match kind {
        ListenerKind::Mixed => InboundKind::Mixed,
        ListenerKind::Socks5 => InboundKind::Socks5,
        ListenerKind::Http => InboundKind::Http,
    };

    let (protocol, target, initial_data, send_connect_reply) = match outcome {
        HandshakeOutcome::TcpConnect {
            protocol,
            target,
            initial_data,
            send_connect_reply,
        } => (protocol, target, initial_data, send_connect_reply),
        HandshakeOutcome::Socks5UdpAssociate { client_hint } => {
            let local_ip = match stream.local_addr() {
                Ok(addr) => addr.ip(),
                Err(e) => {
                    warn!(peer = %peer_addr, error = %e, "failed to query local_addr for UDP ASSOCIATE");
                    let _ = socks5::send_error_reply(&mut stream, &e).await;
                    return;
                }
            };

            let udp_socket = match UdpSocket::bind(SocketAddr::new(local_ip, 0)).await {
                Ok(sock) => sock,
                Err(e) => {
                    warn!(peer = %peer_addr, bind_ip = %local_ip, error = %e, "failed to bind UDP relay socket");
                    let _ = socks5::send_error_reply(&mut stream, &e).await;
                    return;
                }
            };

            let mut reply_addr = match udp_socket.local_addr() {
                Ok(addr) => addr,
                Err(e) => {
                    let _ = socks5::send_error_reply(&mut stream, &e).await;
                    return;
                }
            };
            if reply_addr.ip().is_unspecified() {
                reply_addr.set_ip(local_ip);
            }

            if let Err(e) = socks5::send_udp_associate_reply(&mut stream, reply_addr).await {
                warn!(peer = %peer_addr, error = %e, "failed to send SOCKS5 UDP ASSOCIATE reply");
                return;
            }

            let meta = ConnMetadata::new(
                inbound_kind,
                Network::Udp,
                client_hint.clone(),
                peer_addr,
                config.config_generation,
            );
            udp_relay::run_udp_association(
                meta,
                stream,
                client_hint,
                udp_socket,
                config,
                udp_session_tracker,
                diagnostics,
                shutdown_rx,
            )
            .await;
            return;
        }
    };

    // Phase 2: Build Connection Metadata & Evaluate Rules
    let meta = ConnMetadata::new(
        inbound_kind,
        Network::Tcp,
        target.clone(),
        peer_addr,
        config.config_generation,
    );

    let rule_ctx = RuleEvalContext::new(&meta.target, Network::Tcp, Some(meta.peer_addr));
    let rule_match = config
        .rules
        .evaluate_context(&rule_ctx, &config.resolver)
        .await;
    info!(
        conn_id = meta.conn_id,
        target = %meta.target,
        protocol = ?protocol,
        peer = %meta.peer_addr,
        policy = %rule_match.policy,
        rule = %rule_match.matched_rule,
        "rule evaluated"
    );

    let policy_str = match &rule_match.policy {
        Policy::Direct => "DIRECT".to_string(),
        Policy::Reject => "REJECT".to_string(),
        Policy::RejectDrop => "REJECT-DROP".to_string(),
        Policy::Outbound(name) => name.clone(),
    };
    let _active_guard = diagnostics.register_connection(
        meta.conn_id,
        meta.peer_addr,
        meta.target.clone(),
        policy_str,
    );

    let dial_res = match &rule_match.policy {
        Policy::Reject => {
            match protocol {
                Protocol::Socks5 => {
                    let _ = socks5::send_rule_rejected_reply(&mut stream).await;
                }
                Protocol::HttpConnect => {
                    let _ = http::send_rule_rejected_reply(&mut stream).await;
                }
                Protocol::CleanClose => {}
            }
            return;
        }
        Policy::RejectDrop => {
            // Silently close without sending any protocol error response.
            return;
        }
        Policy::Direct => dial_direct_with_resolver(
            &meta.target,
            config.connect_timeout,
            Arc::clone(&config.resolver),
            ResolvePurpose::DirectTarget,
        )
        .await
        .map(OutboundStream::from),
        Policy::Outbound(name) => match config.outbounds.resolve(name) {
            Ok(ResolvedOutbound::Direct) => dial_direct_with_resolver(
                &meta.target,
                config.connect_timeout,
                Arc::clone(&config.resolver),
                ResolvePurpose::DirectTarget,
            )
            .await
            .map(OutboundStream::from),
            Ok(ResolvedOutbound::Reject) => {
                match protocol {
                    Protocol::Socks5 => {
                        let _ = socks5::send_rule_rejected_reply(&mut stream).await;
                    }
                    Protocol::HttpConnect => {
                        let _ = http::send_rule_rejected_reply(&mut stream).await;
                    }
                    Protocol::CleanClose => {}
                }
                return;
            }
            Ok(ResolvedOutbound::RejectDrop) => {
                return;
            }
            Ok(ResolvedOutbound::Socks5(cfg)) => Socks5Dialer::dial_with_resolver(
                &cfg,
                &meta.target,
                config.connect_timeout,
                Arc::clone(&config.resolver),
            )
            .await
            .map(OutboundStream::from),
            Ok(ResolvedOutbound::Http(cfg)) => {
                HttpDialer::dial_with_resolver(
                    &cfg,
                    &meta.target,
                    config.connect_timeout,
                    Arc::clone(&config.resolver),
                )
                .await
            }
            Ok(ResolvedOutbound::Trojan(cfg)) => {
                TrojanDialer::dial_with_resolver(
                    &cfg,
                    &meta.target,
                    config.connect_timeout,
                    None,
                    Arc::clone(&config.resolver),
                )
                .await
            }
            Ok(ResolvedOutbound::Shadowsocks(cfg)) => {
                ShadowsocksDialer::dial_with_resolver(
                    &cfg,
                    &meta.target,
                    config.connect_timeout,
                    Arc::clone(&config.resolver),
                )
                .await
            }
            Ok(ResolvedOutbound::Vless(cfg)) => {
                VlessDialer::dial_with_resolver(
                    &cfg,
                    &meta.target,
                    config.connect_timeout,
                    None,
                    Arc::clone(&config.resolver),
                )
                .await
            }
            Err(e) => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("outbound resolution failed for '{name}': {e}"),
            )),
        },
    };

    let outbound = match dial_res {
        Ok(outbound) => outbound,
        Err(e) => {
            warn!(target = %target, error = %e, "outbound dial failed");
            // Transmit protocol-appropriate error reply before closing
            match protocol {
                Protocol::Socks5 => {
                    let _ = socks5::send_error_reply(&mut stream, &e).await;
                }
                Protocol::HttpConnect => {
                    let _ = http::send_error_reply(&mut stream, &e).await;
                }
                Protocol::CleanClose => {}
            }
            return;
        }
    };

    // Phase 3: Protocol Success Reply (skipped for plain HTTP forwarding, which streams
    // the rewritten origin-form request directly to the upstream server)
    let reply_res = if send_connect_reply {
        match protocol {
            Protocol::Socks5 => socks5::send_success_reply(&mut stream).await,
            Protocol::HttpConnect => http::send_success_reply(&mut stream).await,
            Protocol::CleanClose => Ok(()),
        }
    } else {
        Ok(())
    };

    if let Err(e) = reply_res {
        warn!(target = %target, error = %e, "failed to send protocol success response to client");
        return;
    }

    // Phase 4: Full-Duplex Forwarding with TCP Half-Close and 300s Idle Timeout
    match copy_bidirectional_with_idle_timeout(
        stream,
        outbound,
        config.idle_timeout,
        initial_data.as_deref(),
    )
    .await
    {
        Ok(stats) => {
            diagnostics.record_transfer(stats.client_to_remote, stats.remote_to_client);
            info!(
                target = %target,
                client_to_remote = stats.client_to_remote,
                remote_to_client = stats.remote_to_client,
                "tunnel closed cleanly"
            );
        }
        Err(e) => {
            debug!(target = %target, error = %e, "tunnel closed with error or idle timeout");
        }
    }
}

/// Convenience runner function matching the orchestrator interface contract.
pub async fn run_server(
    config: InboundConfig,
    tracker: ConnectionTracker,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    let listener = InboundListener::bind(config, tracker).await?;
    listener.run(shutdown_rx).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    fn run_async<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn test_inbound_config_defaults() {
        let config = InboundConfig::default();
        assert_eq!(
            config.mixed_addr,
            Some(SocketAddr::from(([127, 0, 0, 1], 18484)))
        );
        assert_eq!(config.socks_addr, None);
        assert_eq!(config.http_addr, None);
        assert_eq!(config.handshake_timeout, Duration::from_secs(10));
        assert_eq!(config.connect_timeout, Duration::from_secs(10));
        assert_eq!(config.idle_timeout, Duration::from_secs(300));
    }

    #[test]
    fn test_inbound_listener_empty_config_fails() {
        run_async(async {
            let config = InboundConfig {
                mixed_addr: None,
                socks_addr: None,
                http_addr: None,
                ..Default::default()
            };
            let tracker = ConnectionTracker::new(10);
            let res = InboundListener::bind(config, tracker).await;
            assert!(res.is_err());
            assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        });
    }

    #[test]
    fn test_inbound_listener_bind_dynamic_ports() {
        run_async(async {
            let config = InboundConfig {
                mixed_addr: Some("127.0.0.1:0".parse().unwrap()),
                socks_addr: Some("127.0.0.1:0".parse().unwrap()),
                http_addr: Some("127.0.0.1:0".parse().unwrap()),
                ..Default::default()
            };
            let tracker = ConnectionTracker::new(10);
            let listener = InboundListener::bind(config, tracker).await.unwrap();
            let addrs = listener.local_addrs();
            assert_eq!(addrs.len(), 3);
            for (_, addr) in addrs {
                assert_ne!(addr.port(), 0);
            }
        });
    }

    #[test]
    fn test_concurrency_limit_immediate_rejection() {
        run_async(async {
            let tracker = ConnectionTracker::new(1); // Limit of 1
            let config = InboundConfig {
                mixed_addr: Some("127.0.0.1:0".parse().unwrap()),
                socks_addr: None,
                http_addr: None,
                ..Default::default()
            };

            let listener = InboundListener::bind(config, tracker.clone())
                .await
                .unwrap();
            let mixed_addr = listener.local_addrs()[0].1;

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let server_handle = tokio::spawn(async move {
                listener.run(shutdown_rx).await.unwrap();
            });

            // Connect client 1: acquire the sole guard
            let _c1 = TcpStream::connect(mixed_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(tracker.active_count(), 1);

            // Connect client 2: limit exceeded -> rejected and dropped immediately
            let mut c2 = TcpStream::connect(mixed_addr).await.unwrap();
            let mut buf = [0u8; 1];
            // Since server drops c2 immediately, reading should return EOF (0 bytes) or error
            let read_res = c2.read(&mut buf).await;
            assert!(matches!(read_res, Ok(0) | Err(_)));

            // Server active count remains 1
            assert_eq!(tracker.active_count(), 1);

            shutdown_tx.send(true).unwrap();
            server_handle.await.unwrap();
        });
    }

    #[test]
    fn test_graceful_shutdown_stops_accept_loop() {
        run_async(async {
            let config = InboundConfig {
                mixed_addr: Some("127.0.0.1:0".parse().unwrap()),
                socks_addr: None,
                http_addr: None,
                ..Default::default()
            };
            let tracker = ConnectionTracker::new(10);
            let listener = InboundListener::bind(config, tracker).await.unwrap();

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let handle = tokio::spawn(async move {
                listener.run(shutdown_rx).await.unwrap();
            });

            // Trigger shutdown
            tokio::time::sleep(Duration::from_millis(20)).await;
            shutdown_tx.send(true).unwrap();

            // Accept loop should terminate promptly
            let res = tokio::time::timeout(Duration::from_secs(1), handle).await;
            assert!(res.is_ok());
        });
    }

    #[test]
    fn test_inbound_listener_diagnostics_tracking() {
        run_async(async {
            let config = InboundConfig {
                mixed_addr: Some("127.0.0.1:0".parse().unwrap()),
                socks_addr: None,
                http_addr: None,
                ..Default::default()
            };
            let tracker = ConnectionTracker::new(100);
            let listener = InboundListener::bind(config, tracker).await.unwrap();

            let diagnostics = listener.diagnostics();
            assert_eq!(diagnostics.max_connections(), 100);
            assert_eq!(diagnostics.active_count(), 0);
            let status = diagnostics.runtime_status();
            assert!(status.ok);
            assert!(!status.listeners.is_empty());
        });
    }
}
