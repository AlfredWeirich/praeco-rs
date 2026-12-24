//! # Server Runtime & Listener Orchestration
//!
//! This module provides the transport listeners, active upstream health-check
//! loops, and outbound relay tunnel runner used to execute configured Praeco
//! gateway servers.
//!
//! Moving this orchestration into the library crate allows external Rust
//! applications to embed full HTTP/1.1, HTTP/2, HTTP/3 (QUIC), and Zero-Trust
//! tunnel servers programmatically without pulling in CLI-only dependencies
//! (global allocator, tracing subscriber, OTLP exporter, or signal handlers).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use http_body_util::BodyExt;
use hyper::{Request, StatusCode};
#[cfg(feature = "http3")]
use hyper::Response;
use rustls::ServerConfig as RustlsServerConfig;
use tokio::net::TcpListener;
#[cfg(feature = "relay")]
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, trace, warn};

#[cfg(feature = "http3")]
use crate::H3Body;
#[cfg(feature = "grpc")]
use crate::configuration::CachedDescriptorPool;
#[cfg(any(feature = "http3", feature = "relay"))]
use crate::configuration::ServerMetrics;
#[cfg(feature = "relay")]
use crate::configuration::TunnelConfig;
#[cfg(feature = "grpc")]
use crate::middleware::router::build_grpc_pool;
#[cfg(feature = "relay")]
use crate::stack::build_tunnel_tls_connector;
#[cfg(feature = "http3")]
use crate::tls_conf::extract_client_metadata_with_base;
use crate::{
    BoxedCloneService, ConnectionHandler, SrvError,
    configuration::{
        AuthenticationMethod, Config, Protocol, RouteBackendType, ServerConfig, ServiceType,
        UserRole,
    },
    connection_tracker::{AcquireError, ConnectionTracker},
    stack::{
        build_rustls_config_preserving_sessions, build_service_stack_with_registry,
        serve_http_connection,
    },
    tls_conf::PreservedTlsSessionState,
};

/// Spawns and drives all enabled [`ServerConfig`] instances in `config` until
/// `cancel_token` is cancelled, resolving any `Web` handlers from `registry`.
#[tracing::instrument(skip(config, registry, cancel_token))]
pub async fn run_servers_with_registry(
    config: Arc<Config>,
    registry: &crate::ServiceRegistry,
    cancel_token: CancellationToken,
) {
    let mut server_join_set = JoinSet::new();

    for server_config in &config.servers {
        if !server_config.enabled {
            continue;
        }

        let server_config_arc = Arc::new(server_config.clone());
        let service_stack = match build_service_stack_with_registry(&server_config_arc, registry) {
            Ok(svc) => svc,
            Err(e) => {
                error!(
                    "{}: Failed to build initial service stack: {:?}",
                    server_config.name, e
                );
                continue;
            }
        };

        let dynamic_stack = Arc::new(ArcSwap::from_pointee(service_stack));
        let token = cancel_token.clone();

        server_join_set.spawn(async move {
            start_single_server(server_config_arc, token, dynamic_stack).await;
        });
    }

    if server_join_set.is_empty() {
        error!("No enabled servers started; exiting run_servers instead of idling");
        return;
    }

    loop {
        tokio::select! {
            _ = cancel_token.cancelled() => break,
            res = server_join_set.join_next() => {
                match res {
                    Some(Ok(())) => {}
                    Some(Err(e)) => {
                        error!("Server task panicked or failed prematurely: {:?}", e);
                    }
                    None => break,
                }
                if server_join_set.is_empty() {
                    error!("All server listeners stopped unexpectedly; exiting run_servers");
                    return;
                }
            }
        }
    }

    while let Some(res) = server_join_set.join_next().await {
        if let Err(e) = res {
            error!("Server task panicked or failed prematurely: {:?}", e);
        }
    }
}

/// Spawns and drives all enabled [`ServerConfig`] instances in `config` until
/// `cancel_token` is cancelled, then waits for graceful shutdown.
#[tracing::instrument(skip(config, cancel_token))]
pub async fn run_servers(config: Arc<Config>, cancel_token: CancellationToken) {
    run_servers_with_registry(config, &crate::ServiceRegistry::new(), cancel_token).await;
}

/// Default maximum time in-flight connections (and HTTP/3 streams) get to finish
/// after a shutdown was requested. Can be overridden per server via
/// `ServerConfig::graceful_shutdown_timeout_seconds`.
pub const CONNECTION_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time the QUIC endpoint gets to flush `CONNECTION_CLOSE` frames after
/// all HTTP/3 connections have been drained.
#[cfg(feature = "http3")]
const QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum time background tasks (active health checks) get to stop after the
/// server's cancellation token fired.
const BACKGROUND_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Backoff after a transient `accept()` error (e.g. `EMFILE`) to avoid a busy loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Signals a `oneshot::Sender<()>` once `expected` socket-release events have occurred
/// (or on `Drop` as a safety net if a task exits early).
struct SocketReleaseBarrier {
    remaining: std::sync::atomic::AtomicU8,
    tx: std::sync::Mutex<Option<oneshot::Sender<()>>>,
}

impl SocketReleaseBarrier {
    fn new(expected: u8, tx: Option<oneshot::Sender<()>>) -> Arc<Self> {
        let barrier = Arc::new(Self {
            remaining: std::sync::atomic::AtomicU8::new(expected),
            tx: std::sync::Mutex::new(tx),
        });
        if expected == 0 {
            barrier.fire();
        }
        barrier
    }

    fn release(&self) {
        if self
            .remaining
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.fire();
        }
    }

    fn fire(&self) {
        if let Ok(mut guard) = self.tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
    }
}

impl Drop for SocketReleaseBarrier {
    fn drop(&mut self) {
        self.fire();
    }
}

/// Logs panics and unexpected failures of a finished task; cancelled (aborted)
/// tasks are silent because aborting is a deliberate action of the runner.
fn log_task_result(server_name: &str, what: &str, res: Result<(), JoinError>) {
    if let Err(e) = res {
        if e.is_panic() {
            error!("{}: {} task panicked: {:?}", server_name, what, e);
        } else if !e.is_cancelled() {
            error!("{}: {} task failed: {:?}", server_name, what, e);
        }
    }
}

/// Waits for all tasks in `tasks` to finish within `timeout`, then aborts the rest.
///
/// Panics of finished tasks are logged via [`log_task_result`].
async fn drain_tasks(tasks: &mut JoinSet<()>, server_name: &str, what: &str, timeout: Duration) {
    let drain = async {
        while let Some(res) = tasks.join_next().await {
            log_task_result(server_name, what, res);
        }
    };
    if tokio::time::timeout(timeout, drain).await.is_err() {
        warn!(
            "{}: {} did not finish within {:?}; aborting {} remaining task(s)",
            server_name,
            what,
            timeout,
            tasks.len()
        );
        tasks.abort_all();
        while let Some(res) = tasks.join_next().await {
            log_task_result(server_name, what, res);
        }
    }
}

/// Starts a single server instance (HTTP, HTTPS/H3 dual-stack, or outbound Relay tunnel)
/// based on the provided configuration and returns once it has fully stopped.
///
/// # Architecture & Lifecycle
///
/// 1. **Active Health Checks**: For [`ServiceType::Router`], spawns background loops
///    for every upstream with `active_health_check_interval > 0`. They are supervised:
///    panics are logged and the loops are awaited on shutdown.
/// 2. **Tunnel or Listener Dispatch**:
///    - If `server_config.tunnel` is set, connects outbound via mTLS + Yamux with
///      exponential backoff on disconnects.
///    - For [`Protocol::Https`], starts dual-stack TCP (HTTP/1.1 + HTTP/2) and UDP
///      (HTTP/3 over QUIC) listeners via [`spawn_dual_stack`]. If one listener dies
///      unexpectedly, the whole server is shut down instead of running half-dead.
///    - For [`Protocol::Http`], starts a plaintext TCP listener.
/// 3. **Graceful shutdown**: When `cancel_token` fires, listeners stop accepting,
///    in-flight connections get up to `server_config.drain_timeout()` to finish and
///    this function returns only after everything has been drained.
pub async fn start_single_server(
    server_config: Arc<ServerConfig>,
    cancel_token: CancellationToken,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
) {
    start_single_server_with_socket_signal(server_config, cancel_token, dynamic_stack, None).await;
}

/// Hot-reload payload delivered on `SIGHUP` to a running server instance
/// whose listening socket or tunnel target did not change.
#[derive(Clone)]
pub struct ServerReloadUpdate {
    /// Updated server configuration (contains new `parsed_routes` / `UpstreamNode`s,
    /// `oid_mapping`, `parsed_pki_base_oid`, and `connection_limits`).
    pub config: Arc<ServerConfig>,
    /// Pre-validated TLS configuration (when `protocol == Https` or `tunnel.is_some()`).
    pub tls_config: Option<Arc<RustlsServerConfig>>,
}

/// Like [`start_single_server`], but notifies `sockets_released` as soon as the
/// server's listening sockets are closed (before waiting for slow HTTP connection
/// draining to finish), allowing hot-reload restarts on the same port to bind promptly.
pub async fn start_single_server_with_socket_signal(
    server_config: Arc<ServerConfig>,
    cancel_token: CancellationToken,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    sockets_released: Option<oneshot::Sender<()>>,
) {
    let (_reload_tx, reload_rx) = tokio::sync::watch::channel(ServerReloadUpdate {
        config: server_config.clone(),
        tls_config: None,
    });
    start_single_server_reloadable(
        server_config,
        cancel_token,
        dynamic_stack,
        sockets_released,
        reload_rx,
    )
    .await;
}

/// Like [`start_single_server_with_socket_signal`], but also listens on `reload_rx`
/// to hot-reload TLS/mTLS/CRL configurations, OID mappings, connection limits, and
/// active router health-check loops in place on `SIGHUP`.
#[tracing::instrument(skip(server_config, cancel_token, dynamic_stack, sockets_released, reload_rx), fields(server = %server_config.name))]
pub async fn start_single_server_reloadable(
    server_config: Arc<ServerConfig>,
    cancel_token: CancellationToken,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    sockets_released: Option<oneshot::Sender<()>>,
    reload_rx: tokio::sync::watch::Receiver<ServerReloadUpdate>,
) {
    // Per-server token: cancelled by the caller or if a listener dies unexpectedly.
    let server_token = cancel_token.child_token();
    let health_shutdown_token = CancellationToken::new();
    let health_handle = tokio::spawn(supervise_reloadable_health_checks(
        server_config.clone(),
        health_shutdown_token.clone(),
        reload_rx.clone(),
    ));

    serve_listeners(
        &server_config,
        &server_token,
        dynamic_stack,
        sockets_released,
        reload_rx,
    )
    .await;

    if !cancel_token.is_cancelled() {
        error!(
            "{}: Server stopped before a shutdown was requested",
            server_config.name
        );
    }

    server_token.cancel();
    health_shutdown_token.cancel();
    let _ = health_handle.await;
}

/// Supervises active router health-check tasks and restarts them against the new
/// [`UpstreamNode`] instances whenever a `SIGHUP` reload arrives on `reload_rx`.
async fn supervise_reloadable_health_checks(
    initial_config: Arc<ServerConfig>,
    server_token: CancellationToken,
    mut reload_rx: tokio::sync::watch::Receiver<ServerReloadUpdate>,
) {
    let server_name = initial_config.name.clone();
    let mut health_token = server_token.child_token();
    let mut background_tasks: JoinSet<()> = JoinSet::new();

    if initial_config.service == ServiceType::Router {
        spawn_router_health_checks_in(&initial_config, health_token.clone(), &mut background_tasks);
    }

    let mut reload_closed = false;

    loop {
        tokio::select! {
            _ = server_token.cancelled() => break,
            Some(res) = background_tasks.join_next(), if !background_tasks.is_empty() => {
                log_task_result(&server_name, "background", res);
            }
            changed = reload_rx.changed(), if !reload_closed => {
                if changed.is_err() {
                    reload_closed = true;
                    continue;
                }
                let next_cfg = reload_rx.borrow_and_update().config.clone();
                health_token.cancel();
                drain_tasks(
                    &mut background_tasks,
                    &server_name,
                    "background",
                    BACKGROUND_STOP_TIMEOUT,
                )
                .await;

                health_token = server_token.child_token();
                if next_cfg.service == ServiceType::Router {
                    spawn_router_health_checks_in(
                        &next_cfg,
                        health_token.clone(),
                        &mut background_tasks,
                    );
                    info!("{}: Reloaded active health checks for updated upstream targets", server_name);
                }
            }
        }
    }

    health_token.cancel();
    drain_tasks(
        &mut background_tasks,
        &server_name,
        "background",
        BACKGROUND_STOP_TIMEOUT,
    )
    .await;
}

/// Runs the tunnel or listener part of a server until `server_token` is cancelled
/// (or the listeners cannot be started) and drains all in-flight connections.
async fn serve_listeners(
    server_config: &Arc<ServerConfig>,
    server_token: &CancellationToken,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    sockets_released: Option<oneshot::Sender<()>>,
    mut reload_rx: tokio::sync::watch::Receiver<ServerReloadUpdate>,
) {
    let drain_timeout = server_config.drain_timeout();
    let Some(static_name) = server_config.static_name else {
        error!(
            "{}: Missing static_name (ensure ServerConfig::finalize was called)",
            server_config.name
        );
        return;
    };

    let live_oid_mapping = Arc::new(ArcSwap::from_pointee(server_config.oid_mapping.clone()));
    let live_pki_base_oid: Arc<ArcSwap<Option<Arc<[u64]>>>> = Arc::new(ArcSwap::from_pointee(
        server_config.parsed_pki_base_oid.as_deref().map(Arc::from),
    ));
    let connection_tracker = Arc::new(ConnectionTracker::with_server_name(
        server_config.connection_limits.max_connections,
        server_config.connection_limits.max_connections_per_ip,
        &server_config.name,
    ));

    if let Some(tunnel) = &server_config.tunnel {
        #[cfg(not(feature = "relay"))]
        {
            let _ = tunnel;
            let _release_guard = SocketReleaseBarrier::new(1, sockets_released);
            error!(
                "{}: [Server.tunnel] configured, but praeco-rs was compiled without Cargo feature 'relay'",
                server_config.name
            );
            return;
        }
        #[cfg(feature = "relay")]
        {
        let _release_guard = SocketReleaseBarrier::new(1, sockets_released);
        info!(
            "{}: Connecting to Zero-Trust Tunnel at {}",
            server_config.name, tunnel.target_url
        );
        let initial_tls = reload_rx.borrow().tls_config.clone();
        let (tls_config, mut last_resumption): (
            Arc<RustlsServerConfig>,
            Option<PreservedTlsSessionState>,
        ) = match initial_tls {
            Some(cfg) => (cfg, None),
            None => match build_rustls_config_preserving_sessions(server_config.as_ref(), None) {
                Ok((cfg, resumption)) => (Arc::new(cfg), Some(resumption)),
                Err(e) => {
                    error!("{}: TLS Setup Error: {:?}", server_config.name, e);
                    return;
                }
            },
        };
        let live_acceptor = Arc::new(ArcSwap::from_pointee(tokio_rustls::TlsAcceptor::from(
            tls_config,
        )));

        let watcher_token = server_token.child_token();
        let watcher_tracker = connection_tracker.clone();
        let watcher_oids = live_oid_mapping.clone();
        let watcher_base_oid = live_pki_base_oid.clone();
        let watcher_acceptor = live_acceptor.clone();
        let _reload_watcher = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = watcher_token.cancelled() => break,
                    res = reload_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let snap = reload_rx.borrow_and_update().clone();
                        watcher_tracker.update_limits(
                            snap.config.connection_limits.max_connections,
                            snap.config.connection_limits.max_connections_per_ip,
                        );
                        watcher_oids.store(Arc::new(snap.config.oid_mapping.clone()));
                        watcher_base_oid.store(Arc::new(
                            snap.config.parsed_pki_base_oid.as_deref().map(Arc::from),
                        ));
                        let new_tls = match snap.tls_config {
                            Some(cfg) => Some(cfg),
                            None => match build_rustls_config_preserving_sessions(
                                snap.config.as_ref(),
                                last_resumption.as_ref(),
                            ) {
                                Ok((cfg, next_resumption)) => {
                                    last_resumption = Some(next_resumption);
                                    Some(Arc::new(cfg))
                                }
                                Err(_) => None,
                            },
                        };
                        if let Some(tls_cfg) = new_tls {
                            watcher_acceptor.store(Arc::new(tokio_rustls::TlsAcceptor::from(tls_cfg)));
                        }
                    }
                }
            }
        });

        let mut retry_count = 0;
        let initial_delay = Duration::from_secs(1);

        loop {
            if server_token.is_cancelled() {
                break;
            }

            let start_time = std::time::Instant::now();
            if let Err(e) = run_tunnel_with_dynamic_state(
                tunnel.clone(),
                live_acceptor.clone(),
                dynamic_stack.clone(),
                server_token.clone(),
                static_name,
                live_oid_mapping.clone(),
                connection_tracker.clone(),
                drain_timeout,
                live_pki_base_oid.clone(),
            )
            .await
            {
                error!("{}: Tunnel crashed: {:?}", server_config.name, e);
            } else {
                info!("{}: Tunnel connection ended cleanly", server_config.name);
            }

            // If the tunnel ran stably for >= 30 seconds, reset retry_count so future reconnects don't wait 64s
            if start_time.elapsed() >= Duration::from_secs(30) {
                retry_count = 0;
            } else {
                retry_count += 1;
            }

            let delay = initial_delay * 2u32.pow(retry_count.min(6));
            warn!("{}: Reconnecting tunnel in {:?}", server_config.name, delay);

            tokio::select! {
                _ = tokio::time::sleep(delay) => {},
                _ = server_token.cancelled() => {
                    break;
                }
            }
        }
        return;
        }
    }

    let server_addr = match server_config.get_server_ip() {
        Ok(addr) => addr,
        Err(e) => {
            error!("{}: Failed to resolve IP: {:?}", server_config.name, e);
            return;
        }
    };

    info!(
        "{}: Listening on {} ({:?})",
        server_config.name, server_addr, server_config.protocol
    );

    // === HTTPS / DUAL STACK PATH ===
    if server_config.protocol == Protocol::Https {
        let initial_tls = reload_rx.borrow().tls_config.clone();
        let (tls_config, initial_resumption): (
            Arc<RustlsServerConfig>,
            Option<PreservedTlsSessionState>,
        ) = match initial_tls {
            Some(cfg) => (cfg, None),
            None => match build_rustls_config_preserving_sessions(server_config.as_ref(), None) {
                Ok((cfg, resumption)) => (Arc::new(cfg), Some(resumption)),
                Err(e) => {
                    error!("{}: TLS Setup Error: {:?}", server_config.name, e);
                    return;
                }
            },
        };

        let barrier = SocketReleaseBarrier::new(2, sockets_released);
        match spawn_dual_stack_reloadable(
            server_addr,
            tls_config,
            dynamic_stack,
            server_token.clone(),
            static_name,
            live_oid_mapping,
            connection_tracker.clone(),
            drain_timeout,
            Some(barrier),
            live_pki_base_oid,
            Some(reload_rx),
            initial_resumption,
        )
        .await
        {
            Ok(handles) => supervise_dual_stack(handles, server_token, &server_config.name).await,
            Err(e) => error!(
                "{}: HTTPS/Dual Stack Server crashed: {:?}",
                server_config.name, e
            ),
        }
    } else {
        // === HTTP (PLAINTEXT) FALLBACK ===
        let listener = match TcpListener::bind(server_addr).await {
            Ok(l) => l,
            Err(e) => {
                error!("{}: HTTP Bind failed: {}", server_config.name, e);
                return;
            }
        };

        let watcher_token = server_token.child_token();
        let watcher_tracker = connection_tracker.clone();
        let watcher_oids = live_oid_mapping.clone();
        let _reload_watcher = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = watcher_token.cancelled() => break,
                    res = reload_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let snap = reload_rx.borrow_and_update().clone();
                        watcher_tracker.update_limits(
                            snap.config.connection_limits.max_connections,
                            snap.config.connection_limits.max_connections_per_ip,
                        );
                        watcher_oids.store(Arc::new(snap.config.oid_mapping.clone()));
                    }
                }
            }
        });

        let barrier = SocketReleaseBarrier::new(1, sockets_released);
        let mut conn_tasks: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                _ = server_token.cancelled() => break,
                Some(res) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                    log_task_result(static_name, "connection", res);
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer_addr)) => {
                            let peer_ip = peer_addr.ip();
                            let conn_guard = match connection_tracker.acquire(Some(peer_ip)) {
                                Ok(guard) => guard,
                                Err(AcquireError::GlobalLimitReached { current, max }) => {
                                    warn!(
                                        "{}: Global connection limit reached ({} >= {}), dropping HTTP connection from {}",
                                        static_name, current, max, peer_addr
                                    );
                                    drop(stream);
                                    continue;
                                }
                                Err(AcquireError::IpLimitReached { ip, current, max }) => {
                                    warn!(
                                        "{}: Per-IP connection limit reached for {} ({} >= {}), dropping HTTP connection",
                                        static_name, ip, current, max
                                    );
                                    drop(stream);
                                    continue;
                                }
                            };
                            let _ = stream.set_nodelay(true);
                            let dynamic_stack = dynamic_stack.clone();
                            let conn_token = server_token.clone();
                            let oid_mapping = live_oid_mapping.clone();
                            conn_tasks.spawn(async move {
                                let _guard = conn_guard;
                                let handler = ConnectionHandler::with_dynamic_stack_and_oids(
                                    dynamic_stack,
                                    peer_addr,
                                    Vec::new(),
                                    None,
                                    None,
                                    oid_mapping,
                                );
                                serve_http_connection(stream, handler, conn_token).await;
                            });
                        }
                        Err(e) => {
                            error!("{}: HTTP Accept error: {}", server_config.name, e);
                            tokio::select! {
                                _ = server_token.cancelled() => break,
                                _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                            }
                        }
                    }
                }
            }
        }

        // Release the listening socket first so a successor can bind immediately.
        drop(listener);
        barrier.release();
        drain_tasks(&mut conn_tasks, static_name, "connection", drain_timeout).await;
    }
}

/// Waits for both dual-stack listeners.
///
/// If one listener ends before a shutdown was requested (panic or unexpected exit),
/// the server token is cancelled so the sibling listener and the health checks do
/// not keep running half-dead, and both listeners are awaited.
async fn supervise_dual_stack(
    handles: DualStackHandles,
    server_token: &CancellationToken,
    server_name: &str,
) {
    let DualStackHandles {
        mut tcp_task,
        mut udp_task,
    } = handles;

    let (tcp_res, udp_res) = tokio::select! {
        res = &mut tcp_task => {
            if !server_token.is_cancelled() {
                error!("{}: TCP listener exited unexpectedly; shutting down server", server_name);
            }
            server_token.cancel();
            (res, udp_task.await)
        }
        res = &mut udp_task => {
            if !server_token.is_cancelled() {
                error!("{}: UDP/QUIC listener exited unexpectedly; shutting down server", server_name);
            }
            server_token.cancel();
            (tcp_task.await, res)
        }
    };

    log_task_result(server_name, "TCP listener", tcp_res);
    log_task_result(server_name, "UDP/QUIC listener", udp_res);
}

/// Spawns background active health-checker loops for upstream router targets.
///
/// Evaluates all `parsed_routes` in `server_config`. For any backend marked with a
/// non-zero `active_health_check_interval`, this provisions keep-alive Hyper clients
/// (HTTP/2-only for gRPC, standard for REST) and spawns periodic probes.
///
/// The probes run detached; a small reaper task logs panics. Use
/// [`spawn_router_health_checks_in`] to supervise them in your own [`JoinSet`].
pub fn spawn_router_health_checks(
    server_config: &Arc<ServerConfig>,
    cancel_token: CancellationToken,
) {
    let mut tasks: JoinSet<()> = JoinSet::new();
    spawn_router_health_checks_in(server_config, cancel_token, &mut tasks);
    if tasks.is_empty() {
        return;
    }

    let server_name = server_config.name.clone();
    tokio::spawn(async move {
        while let Some(res) = tasks.join_next().await {
            log_task_result(&server_name, "health-check", res);
        }
    });
}

/// Like [`spawn_router_health_checks`], but spawns the probe loops into the caller's
/// `tasks` set so they can be supervised, awaited and aborted together with the server.
pub fn spawn_router_health_checks_in(
    server_config: &Arc<ServerConfig>,
    cancel_token: CancellationToken,
    tasks: &mut JoinSet<()>,
) {
    let Some(router_params) = &server_config.router_params else {
        return;
    };

    let has_active_checks = server_config.parsed_routes.iter().any(|route| {
        !route.backend_type.is_local_backend()
            && route.iter_targets().any(|(_, _, target)| {
                target.active_health_check_interval > 0 && !target.upstreams.is_empty()
            })
    });
    if !has_active_checks {
        return;
    }

    // --- 1. TLS Context Initialization for Upstreams ---
    let root_store = match common::build_root_store(
        router_params.ssl_root_certificate.as_deref().map(std::path::Path::new),
    ) {
        Ok(store) => store,
        Err(e) => {
            error!(
                "{}: Failed to build root store for health checks: {}",
                server_config.name, e
            );
            return;
        }
    };

    let is_mtls = router_params.authentication == AuthenticationMethod::ClientCert;

    let tls_client_config = match if is_mtls {
        common::build_tls_client_config(
            root_store,
            router_params.ssl_client_certificate.as_deref().map(std::path::Path::new),
            router_params.ssl_client_key.as_deref().map(std::path::Path::new),
        )
    } else {
        common::build_tls_client_config(root_store, None, None)
    } {
        Ok(cfg) => cfg,
        Err(e) => {
            error!(
                "{}: Failed to build TLS client config for health checks: {}",
                server_config.name, e
            );
            return;
        }
    };

    // --- 2. Connection Pool Setup ---
    let connect_timeout = (router_params.connect_timeout_seconds > 0)
        .then(|| Duration::from_secs(router_params.connect_timeout_seconds));
    let idle_timeout = Some(Duration::from_secs(router_params.idle_timeout_seconds));

    let grpc_pool_config = common::client::ClientPoolConfig::default()
        .with_idle_timeout(idle_timeout)
        .with_max_idle_per_host(Some(16))
        .with_http2_only(true)
        .with_connect_timeout(connect_timeout);
    let grpc_client = common::client::build_hyper_client(tls_client_config.clone(), grpc_pool_config);

    let pool_config = common::client::ClientPoolConfig::default()
        .with_idle_timeout(idle_timeout)
        .with_max_idle_per_host(Some(16))
        .with_http2_only(false)
        .with_connect_timeout(connect_timeout);
    let client = common::client::build_hyper_client(tls_client_config, pool_config);

    let jwt_token = router_params
        .jwt
        .as_ref()
        .and_then(|t| hyper::header::HeaderValue::from_str(&format!("Bearer {}", t)).ok());

    let proto_str = match router_params.protocol {
        Protocol::Https => "https",
        Protocol::Http => "http",
    };

    // --- 3. Active Health Check Initialization ---
    for (_, backend_type, target_ref) in server_config
        .parsed_routes
        .iter()
        .flat_map(|route| route.iter_targets())
    {
        let interval = target_ref.active_health_check_interval;
        if interval == 0 {
            continue;
        }

        let is_grpc = *backend_type == RouteBackendType::GrpcTranscoding
            || *backend_type == RouteBackendType::GrpcPassthrough;

        for (idx, node) in target_ref.upstreams.iter().enumerate() {
            let client = if is_grpc {
                grpc_client.clone()
            } else {
                client.clone()
            };

            let token = cancel_token.clone();
            let Some(authority) = node.uri.authority() else {
                error!(
                    "{}: Skipping health check for upstream '{}' without authority",
                    server_config.name, node.uri
                );
                continue;
            };

            let base_uri_str = format!(
                "{}://{}",
                node.uri.scheme_str().unwrap_or(proto_str),
                authority.as_str()
            );
            #[cfg_attr(not(feature = "grpc"), allow(unused_variables))]
            let Ok(base_uri) = base_uri_str.parse::<hyper::Uri>() else {
                error!(
                    "{}: Invalid upstream base URI for health check: '{}'",
                    server_config.name, base_uri_str
                );
                continue;
            };
            let Ok(rest_uri) = format!("{}/health", base_uri_str).parse::<hyper::Uri>() else {
                error!(
                    "{}: Invalid REST health check URI for '{}'",
                    server_config.name, base_uri_str
                );
                continue;
            };

            let server_name = server_config.static_name.unwrap_or("unknown");
            let interval_dur = Duration::from_secs(interval);
            let target_arc = target_ref.clone();
            let auth_header = jwt_token.clone();
            let router_params = router_params.clone();

            tasks.spawn(async move {
                // Startup grace period (10 seconds): allow co-started or manually launched
                // backend services (which may first fetch JWKS from Praeco's IdP) to bind
                // their listening ports before running the first active health check.
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                }

                let mut ticker = tokio::time::interval(interval_dur);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                #[cfg_attr(not(feature = "grpc"), allow(unused_mut))]
                let mut grpc_health_path: Option<String> = None;
                let mut reflection_attempts: usize = 0;

                loop {
                    tokio::select! {
                        _ = token.cancelled() => break,
                        _ = ticker.tick() => {
                            let final_uri;
                            let mut req_builder = Request::builder();

                            if is_grpc {
                                #[cfg(not(feature = "grpc"))]
                                {
                                    let _ = (&mut reflection_attempts, &router_params);
                                    continue;
                                }
                                #[cfg(feature = "grpc")]
                                {
                                if grpc_health_path.is_none() {
                                    reflection_attempts += 1;

                                    match build_grpc_pool(&base_uri, Some(&router_params)).await {
                                        Ok(p) => {
                                            for service in p.services() {
                                                for method in service.methods() {
                                                    if method.name() == "health" {
                                                        grpc_health_path = Some(format!("/{}/health", service.full_name()));
                                                        break;
                                                    }
                                                }
                                                if grpc_health_path.is_some() { break; }
                                            }

                                            let mut pool_guard = target_arc.grpc_pool.write().await;
                                            if pool_guard.is_none() {
                                                *pool_guard = Some(CachedDescriptorPool {
                                                    pool: p,
                                                    created_at: std::time::Instant::now(),
                                                });
                                            }
                                            drop(pool_guard);

                                            if grpc_health_path.is_none() {
                                                if !target_arc.upstreams[idx].is_alive.load(std::sync::atomic::Ordering::Relaxed) {
                                                    info!("{}: gRPC reflection health check recovered '{}'", server_name, base_uri);
                                                    target_arc.upstreams[idx].mark_alive();
                                                }
                                                continue;
                                            }
                                        }
                                        Err(e) => {
                                            if target_arc.upstreams[idx].is_alive.load(std::sync::atomic::Ordering::Relaxed)
                                                || reflection_attempts <= 3
                                                || reflection_attempts.is_multiple_of(10)
                                            {
                                                tracing::warn!(
                                                    "{}: Active health check failed to connect to gRPC upstream '{}': {:?} — marking node DEAD (Circuit OPEN)",
                                                    server_name,
                                                    base_uri,
                                                    e
                                                );
                                            }
                                            target_arc.upstreams[idx].mark_dead();
                                            continue;
                                        }
                                    }
                                }

                                if let Some(path) = &grpc_health_path {
                                    let Ok(uri) = format!("{}{}", base_uri_str, path).parse::<hyper::Uri>() else {
                                        continue;
                                    };
                                    final_uri = uri;
                                    req_builder = req_builder
                                        .method(hyper::Method::POST)
                                        .uri(final_uri.clone())
                                        .header("content-type", "application/grpc")
                                        .header("te", "trailers");
                                } else {
                                    continue;
                                }
                                }
                            } else {
                                final_uri = rest_uri.clone();
                                req_builder = req_builder.method(hyper::Method::GET).uri(final_uri.clone());
                            }

                            if let Some(ref header_val) = auth_header {
                                req_builder = req_builder.header(hyper::header::AUTHORIZATION, header_val.clone());
                            }

                            let req_body = if is_grpc && grpc_health_path.is_some() {
                                let payload = bytes::Bytes::from(vec![0u8, 0, 0, 0, 0]);
                                http_body_util::Full::new(payload).map_err(|e| match e {}).boxed()
                            } else {
                                http_body_util::Empty::<bytes::Bytes>::new().map_err(|e| match e {}).boxed()
                            };

                            let Ok(req) = req_builder.body(req_body) else {
                                continue;
                            };

                            match execute_health_probe(
                                &client,
                                req,
                                is_grpc,
                                ACTIVE_HEALTH_CHECK_TIMEOUT,
                            )
                            .await
                            {
                                HealthProbeResult::Healthy(score) => {
                                    target_arc.upstreams[idx]
                                        .current_score
                                        .store(score, std::sync::atomic::Ordering::Relaxed);
                                    tracing::trace!(
                                        "{}: Health check successful for '{}', score: {}",
                                        server_name,
                                        final_uri,
                                        score
                                    );
                                    if !target_arc.upstreams[idx]
                                        .is_alive
                                        .load(std::sync::atomic::Ordering::Relaxed)
                                    {
                                        info!("{}: Health check recovered '{}'", server_name, final_uri);
                                        target_arc.upstreams[idx].mark_alive();
                                    }
                                }
                                HealthProbeResult::Unhealthy {
                                    status,
                                    health_score_ok,
                                } => {
                                    record_health_check_failure(&target_arc.upstreams[idx], || {
                                        tracing::warn!(
                                            "{}: Health check failed status {} for '{}' (Score OK: {})",
                                            server_name,
                                            status,
                                            final_uri,
                                            health_score_ok
                                        );
                                    });
                                }
                                HealthProbeResult::NetworkError(e) => {
                                    record_health_check_failure(&target_arc.upstreams[idx], || {
                                        tracing::warn!(
                                            "{}: Health check network error for '{}': {}",
                                            server_name,
                                            final_uri,
                                            e
                                        );
                                    });
                                }
                                HealthProbeResult::TimedOut => {
                                    record_health_check_failure(&target_arc.upstreams[idx], || {
                                        tracing::warn!(
                                            "{}: Health check timed out after {}s for '{}'",
                                            server_name,
                                            ACTIVE_HEALTH_CHECK_TIMEOUT.as_secs(),
                                            final_uri
                                        );
                                    });
                                }
                            }
                        }
                    }
                }
            });
        }
    }
}

/// Overall deadline covering both response headers and bounded body read of an active health probe (`P-04`).
const ACTIVE_HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum bytes buffered from an active health-check response body (`64 KiB`).
const ACTIVE_HEALTH_CHECK_MAX_BODY_BYTES: usize = 64 * 1024;

/// Outcome of executing a single active health-check HTTP or gRPC probe within a bounded deadline.
#[derive(Debug, PartialEq, Eq)]
enum HealthProbeResult {
    /// Upstream returned `200 OK` and a positive health score.
    Healthy(usize),
    /// Upstream returned a non-200 HTTP status, unreadable body, or score `0`.
    Unhealthy {
        status: StatusCode,
        health_score_ok: bool,
    },
    /// Transport/HTTP failure while sending the request.
    NetworkError(String),
    /// Request headers or body read exceeded the probe deadline.
    TimedOut,
}

/// Executes an active health-check request and bounded body read under one shared timeout (`P-04`).
async fn execute_health_probe<B>(
    client: &hyper_util::client::legacy::Client<
        common::client::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        B,
    >,
    req: Request<B>,
    is_grpc: bool,
    timeout_duration: Duration,
) -> HealthProbeResult
where
    B: http_body::Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let probe = async {
        let resp = client.request(req).await.map_err(|e| e.to_string())?;
        let resp_status = resp.status();
        if resp_status != StatusCode::OK {
            return Ok(HealthProbeResult::Unhealthy {
                status: resp_status,
                health_score_ok: true,
            });
        }

        let limited_body =
            http_body_util::Limited::new(resp.into_body(), ACTIVE_HEALTH_CHECK_MAX_BODY_BYTES);
        let Ok(collected) = limited_body.collect().await else {
            return Ok(HealthProbeResult::Unhealthy {
                status: resp_status,
                health_score_ok: false,
            });
        };
        let bytes = collected.to_bytes();
        let score_opt = if is_grpc {
            parse_grpc_health_score(&bytes)
        } else {
            parse_rest_health_score(&bytes)
        };
        match score_opt {
            Some(score) if score > 0 => Ok(HealthProbeResult::Healthy(score)),
            _ => Ok(HealthProbeResult::Unhealthy {
                status: resp_status,
                health_score_ok: false,
            }),
        }
    };

    match tokio::time::timeout(timeout_duration, probe).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(err_msg)) => HealthProbeResult::NetworkError(err_msg),
        Err(_) => HealthProbeResult::TimedOut,
    }
}

/// Decodes a gRPC health-check response frame (`[compressed: u8][len: u32 BE][protobuf]`)
/// and extracts field 1 (`score` varint) if well-formed.
fn parse_grpc_health_score(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 5 {
        return None;
    }
    let len_bytes: [u8; 4] = [bytes[1], bytes[2], bytes[3], bytes[4]];
    let payload_len = u32::from_be_bytes(len_bytes) as usize;
    let frame_end = 5usize.checked_add(payload_len)?;
    if bytes.len() < frame_end {
        return None;
    }
    let raw_payload = &bytes[5..frame_end];
    if raw_payload.len() < 2 || raw_payload[0] != 0x08 {
        return None;
    }
    let mut score = 0usize;
    let mut shift = 0;
    for &b in &raw_payload[1..] {
        score |= ((b & 0x7F) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(score);
        }
        shift += 7;
        if shift >= 32 {
            return None;
        }
    }
    None
}

/// Extracts the numeric `"score"` field from a REST `/health` JSON payload.
fn parse_rest_health_score(bytes: &[u8]) -> Option<usize> {
    let json: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let score = json.get("score")?.as_u64()?;
    usize::try_from(score).ok()
}

/// Resets an upstream node's health score, trips its circuit breaker on transition,
/// or refreshes `last_failure_time` while already dead.
fn record_health_check_failure(
    node: &crate::configuration::UpstreamNode,
    log_transition: impl FnOnce(),
) {
    node.current_score
        .store(0, std::sync::atomic::Ordering::Relaxed);
    if node.is_alive.load(std::sync::atomic::Ordering::Relaxed) {
        log_transition();
        node.mark_dead();
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        node.last_failure_time
            .store(now, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Join handles of the two accept loops started by [`spawn_dual_stack`].
///
/// Dropping the handles detaches the loops (they keep running until the
/// cancellation token fires); awaiting them waits for the graceful drain.
#[derive(Debug)]
pub struct DualStackHandles {
    /// TCP accept loop (HTTP/1.1 + HTTP/2 over TLS).
    pub tcp_task: JoinHandle<()>,
    /// UDP accept loop (HTTP/3 over QUIC).
    pub udp_task: JoinHandle<()>,
}

/// Runs a dual-stack HTTPS server supporting both TCP (HTTP/1.1, HTTP/2) and UDP (HTTP/3 over QUIC)
/// on the same socket address.
///
/// Returns as soon as both sockets are bound and the accept loops are running; the loops
/// stay detached. Use [`spawn_dual_stack`] to obtain their [`JoinHandle`]s and supervise them.
///
/// # Errors
///
/// Returns [`SrvError`] if the TCP or UDP socket cannot be bound or the QUIC TLS
/// configuration is invalid. In that case no task is left running.
pub async fn run_dual_stack(
    server_addr: SocketAddr,
    tls_config: RustlsServerConfig,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    connection_tracker: Arc<ConnectionTracker>,
) -> Result<(), SrvError> {
    spawn_dual_stack(
        server_addr,
        tls_config,
        dynamic_stack,
        cancel_token,
        server_name,
        oid_mapping,
        connection_tracker,
    )
    .await
    .map(|_| ())
}

/// Binds the TCP and UDP sockets and spawns the HTTPS (TCP) and HTTP/3 (QUIC) accept loops.
///
/// Both sockets are bound **before** any task is spawned, so a failing second bind never
/// leaves the first accept loop running. When `cancel_token` fires, both loops stop
/// accepting, release their sockets, drain in-flight connections for up to
/// [`CONNECTION_DRAIN_TIMEOUT`] and then finish; awaiting the returned handles waits for that.
///
/// # Errors
///
/// Returns [`SrvError`] if the TCP/UDP bind fails or the QUIC TLS configuration is invalid.
pub async fn spawn_dual_stack(
    server_addr: SocketAddr,
    tls_config: RustlsServerConfig,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    connection_tracker: Arc<ConnectionTracker>,
) -> Result<DualStackHandles, SrvError> {
    spawn_dual_stack_inner(
        server_addr,
        tls_config,
        dynamic_stack,
        cancel_token,
        server_name,
        oid_mapping,
        connection_tracker,
        CONNECTION_DRAIN_TIMEOUT,
        None,
        Config::try_global().and_then(|c| c.parsed_pki_base_oid.as_deref().map(Arc::from)),
    )
    .await
}

/// Like [`spawn_dual_stack`], with explicit `drain_timeout`, optional `release_barrier`,
/// and optional per-server `pki_base_oid`.
#[allow(clippy::too_many_arguments)]
async fn spawn_dual_stack_inner(
    server_addr: SocketAddr,
    tls_config: RustlsServerConfig,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
    release_barrier: Option<Arc<SocketReleaseBarrier>>,
    pki_base_oid: Option<Arc<[u64]>>,
) -> Result<DualStackHandles, SrvError> {
    spawn_dual_stack_reloadable(
        server_addr,
        Arc::new(tls_config),
        dynamic_stack,
        cancel_token,
        server_name,
        Arc::new(ArcSwap::new(oid_mapping)),
        connection_tracker,
        drain_timeout,
        release_barrier,
        Arc::new(ArcSwap::from_pointee(pki_base_oid)),
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn spawn_dual_stack_reloadable(
    server_addr: SocketAddr,
    arc_tls_config: Arc<RustlsServerConfig>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    live_oid_mapping: Arc<ArcSwap<HashMap<String, UserRole>>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
    release_barrier: Option<Arc<SocketReleaseBarrier>>,
    live_pki_base_oid: Arc<ArcSwap<Option<Arc<[u64]>>>>,
    reload_rx: Option<tokio::sync::watch::Receiver<ServerReloadUpdate>>,
    mut last_resumption: Option<PreservedTlsSessionState>,
) -> Result<DualStackHandles, SrvError> {
    // Bind everything first: on failure the already-bound socket is simply dropped.
    let tcp_listener = TcpListener::bind(server_addr)
        .await
        .map_err(|e| SrvError::Other(format!("TCP bind failed on {server_addr}: {e}")))?;
    #[cfg(feature = "http3")]
    let quic_endpoint = build_quic_endpoint(server_addr, &arc_tls_config)?;
    let live_acceptor = Arc::new(ArcSwap::from_pointee(tokio_rustls::TlsAcceptor::from(
        arc_tls_config,
    )));

    if let Some(mut rx) = reload_rx {
        let watcher_token = cancel_token.child_token();
        let watcher_tracker = connection_tracker.clone();
        let watcher_oids = live_oid_mapping.clone();
        let watcher_base_oid = live_pki_base_oid.clone();
        let watcher_acceptor = live_acceptor.clone();
        #[cfg(feature = "http3")]
        let watcher_endpoint = quic_endpoint.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = watcher_token.cancelled() => break,
                    res = rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let snap = rx.borrow_and_update().clone();
                        watcher_tracker.update_limits(
                            snap.config.connection_limits.max_connections,
                            snap.config.connection_limits.max_connections_per_ip,
                        );
                        watcher_oids.store(Arc::new(snap.config.oid_mapping.clone()));
                        watcher_base_oid.store(Arc::new(
                            snap.config.parsed_pki_base_oid.as_deref().map(Arc::from),
                        ));
                        let new_tls = match snap.tls_config {
                            Some(cfg) => Some(cfg),
                            None => match build_rustls_config_preserving_sessions(
                                snap.config.as_ref(),
                                last_resumption.as_ref(),
                            ) {
                                Ok((cfg, next_resumption)) => {
                                    last_resumption = Some(next_resumption);
                                    Some(Arc::new(cfg))
                                }
                                Err(_) => None,
                            },
                        };
                        if let Some(tls_cfg) = new_tls {
                            watcher_acceptor.store(Arc::new(tokio_rustls::TlsAcceptor::from(
                                tls_cfg.clone(),
                            )));
                            #[cfg(feature = "http3")]
                            if let Ok(quinn_cfg) = build_quinn_server_config(&tls_cfg) {
                                watcher_endpoint.set_server_config(Some(quinn_cfg));
                            }
                        }
                    }
                }
            }
        });
    }

    let tcp_task = tokio::spawn(run_tcp_accept_loop(
        tcp_listener,
        live_acceptor,
        dynamic_stack.clone(),
        cancel_token.clone(),
        server_name,
        live_oid_mapping.clone(),
        connection_tracker.clone(),
        drain_timeout,
        release_barrier.clone(),
        live_pki_base_oid.clone(),
    ));
    #[cfg(feature = "http3")]
    let udp_task = tokio::spawn(run_udp_accept_loop(
        quic_endpoint,
        dynamic_stack,
        cancel_token,
        server_name,
        live_oid_mapping,
        connection_tracker,
        drain_timeout,
        release_barrier,
        live_pki_base_oid,
    ));
    #[cfg(not(feature = "http3"))]
    let udp_task = {
        tracing::debug!(
            "{}: HTTP/3 QUIC listener skipped (compiled without Cargo feature 'http3')",
            server_name
        );
        if let Some(barrier) = release_barrier {
            barrier.release();
        }
        tokio::spawn(async {})
    };

    Ok(DualStackHandles { tcp_task, udp_task })
}

/// Accept loop for HTTPS traffic (HTTP/1.1 and HTTP/2) on an already bound listener.
///
/// Connection tasks are tracked in a [`JoinSet`]: finished ones are reaped while running
/// (panics are logged) and the remaining ones are drained after `cancel_token` fired.
#[allow(clippy::too_many_arguments)]
async fn run_tcp_accept_loop(
    tcp_listener: TcpListener,
    live_acceptor: Arc<ArcSwap<tokio_rustls::TlsAcceptor>>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    live_oid_mapping: Arc<ArcSwap<HashMap<String, UserRole>>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
    release_barrier: Option<Arc<SocketReleaseBarrier>>,
    live_pki_base_oid: Arc<ArcSwap<Option<Arc<[u64]>>>>,
) {
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            _ = cancel_token.cancelled() => break,
            Some(res) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                log_task_result(server_name, "connection", res);
            }
            res = tcp_listener.accept() => {
                match res {
                    Ok((stream, peer_addr)) => {
                        let peer_ip = peer_addr.ip();
                        let conn_guard = match connection_tracker.acquire(Some(peer_ip)) {
                            Ok(guard) => guard,
                            Err(AcquireError::GlobalLimitReached { current, max }) => {
                                warn!("{}: Global connection limit reached ({} >= {}), dropping TCP connection from {}", server_name, current, max, peer_addr);
                                drop(stream);
                                continue;
                            }
                            Err(AcquireError::IpLimitReached { ip, current, max }) => {
                                warn!("{}: Per-IP connection limit reached for {} ({} >= {}), dropping TCP connection", server_name, ip, current, max);
                                drop(stream);
                                continue;
                            }
                        };
                        let _ = stream.set_nodelay(true);
                        let acceptor = (**live_acceptor.load()).clone();
                        let dynamic_stack = dynamic_stack.clone();
                        let oid_mapping = live_oid_mapping.clone();
                        let conn_token = cancel_token.clone();
                        let pki_base_oid = (**live_pki_base_oid.load()).clone();
                        conn_tasks.spawn(async move {
                            let _guard = conn_guard;
                            trace!("{}: TCP Connection accepted", server_name);
                            let _ = crate::stack::serve_tls_connection_with_dynamic_oids(
                                stream,
                                peer_addr,
                                &acceptor,
                                &dynamic_stack,
                                &oid_mapping,
                                conn_token,
                                server_name,
                                pki_base_oid.as_deref(),
                                None,
                            )
                            .await;
                        });
                    }
                    Err(e) => {
                        error!("{}: TCP Accept error: {}", server_name, e);
                        tokio::select! {
                            _ = cancel_token.cancelled() => break,
                            _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    }

    // Release the listening socket first so a successor can bind immediately.
    drop(tcp_listener);
    if let Some(barrier) = release_barrier {
        barrier.release();
    }
    drain_tasks(&mut conn_tasks, server_name, "connection", drain_timeout).await;
}

/// Builds a `quinn::ServerConfig` from a `RustlsServerConfig` with Praeco's HTTP/3 transport parameters.
#[cfg(feature = "http3")]
fn build_quinn_server_config(
    tls_config: &Arc<RustlsServerConfig>,
) -> Result<quinn::ServerConfig, SrvError> {
    let mut quic_tls_models = rustls::ServerConfig::clone(tls_config);
    quic_tls_models.alpn_protocols = vec![b"h3".to_vec()];

    let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from(quic_tls_models)
        .map_err(|e| SrvError::Other(format!("TLS Config Error for QUIC: {e}")))?;

    let mut quinn_server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));

    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(128u32.into());
    transport.max_concurrent_bidi_streams(128u32.into());
    transport.receive_window(8_388_608u32.into());
    transport.send_window(8_388_608u64);
    transport.stream_receive_window(1_048_576u32.into());
    let idle_timeout = quinn::IdleTimeout::try_from(Duration::from_secs(30))
        .map_err(|e| SrvError::Other(format!("Invalid QUIC idle timeout: {e}")))?;
    transport.max_idle_timeout(Some(idle_timeout));
    // Disable server-side QUIC PING keep-alives so `max_idle_timeout` actually closes idle connections.
    transport.keep_alive_interval(None);
    quinn_server_config.transport_config(Arc::new(transport));

    Ok(quinn_server_config)
}

/// Builds the QUIC server endpoint (and binds its UDP socket) for HTTP/3.
#[cfg(feature = "http3")]
fn build_quic_endpoint(
    server_addr: SocketAddr,
    tls_config: &Arc<RustlsServerConfig>,
) -> Result<quinn::Endpoint, SrvError> {
    let quinn_server_config = build_quinn_server_config(tls_config)?;
    quinn::Endpoint::server(quinn_server_config, server_addr)
        .map_err(|e| SrvError::Other(format!("QUIC UDP bind failed on {server_addr}: {e}")))
}

/// Accept loop for HTTP/3 traffic using QUIC (`quinn` and `h3`) on an already bound endpoint.
///
/// On shutdown it stops accepting new connections, lets the per-connection tasks finish their
/// in-flight streams (they send an HTTP/3 `GOAWAY`), and only then closes the endpoint.
#[cfg(feature = "http3")]
#[allow(clippy::too_many_arguments)]
async fn run_udp_accept_loop(
    endpoint: quinn::Endpoint,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    live_oid_mapping: Arc<ArcSwap<HashMap<String, UserRole>>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
    release_barrier: Option<Arc<SocketReleaseBarrier>>,
    live_pki_base_oid: Arc<ArcSwap<Option<Arc<[u64]>>>>,
) {
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            _ = cancel_token.cancelled() => break,
            Some(res) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                log_task_result(server_name, "H3 connection", res);
            }
            res = endpoint.accept() => {
                let Some(conn) = res else { break };

                if !conn.remote_address_validated() && conn.may_retry() {
                    if let Err(e) = conn.retry() {
                        trace!("{}: Failed to send QUIC retry packet: {:?}", server_name, e);
                    }
                    continue;
                }

                let peer_ip = conn.remote_address().ip();
                let conn_guard = match connection_tracker.acquire(Some(peer_ip)) {
                    Ok(guard) => guard,
                    Err(AcquireError::GlobalLimitReached { current, max }) => {
                        warn!("{}: Global connection limit reached ({} >= {}), dropping QUIC connection from {}", server_name, current, max, conn.remote_address());
                        conn.refuse();
                        continue;
                    }
                    Err(AcquireError::IpLimitReached { ip, current, max }) => {
                        warn!("{}: Per-IP connection limit reached for {} ({} >= {}), dropping QUIC connection", server_name, ip, current, max);
                        conn.refuse();
                        continue;
                    }
                };
                trace!("{}: UDP Connection accepted", server_name);
                let dynamic_stack = dynamic_stack.clone();
                let oid_mapping = live_oid_mapping.clone();
                let conn_token = cancel_token.clone();
                let pki_base_oid = (**live_pki_base_oid.load()).clone();

                conn_tasks.spawn(async move {
                    let _guard = conn_guard;
                    if let Err(e) = handle_h3_connection(
                        conn,
                        dynamic_stack,
                        server_name,
                        oid_mapping,
                        conn_token,
                        drain_timeout,
                        pki_base_oid,
                    )
                    .await
                    {
                        error!("{}: H3 Connection Error: {:?}", server_name, e);
                    }
                });
            }
        }
    }

    // Refuse new handshakes while the existing connections finish their streams. The
    // per-connection drain is bounded by `drain_timeout`, so this outer bound
    // carries a small margin to avoid aborting a connection that is just about to finish.
    endpoint.set_server_config(None);
    drain_tasks(
        &mut conn_tasks,
        server_name,
        "H3 connection",
        drain_timeout + Duration::from_secs(1),
    )
    .await;

    endpoint.close(0u32.into(), b"shutdown");
    if tokio::time::timeout(QUIC_IDLE_TIMEOUT, endpoint.wait_idle())
        .await
        .is_err()
    {
        trace!("{}: QUIC endpoint did not become idle in time", server_name);
    }
    drop(endpoint);
    if let Some(barrier) = release_barrier {
        barrier.release();
    }
}

/// Maximum concurrent HTTP/3 request streams processed per QUIC connection.
#[cfg(feature = "http3")]
const MAX_CONCURRENT_H3_STREAMS: u32 = 128;

/// Shared per-connection state for multiplexed HTTP/3 request streams.
#[cfg(feature = "http3")]
struct H3ConnState {
    handler: ConnectionHandler,
    semaphore: tokio::sync::Semaphore,
}

/// Panic-safe RAII permit guard for an active HTTP/3 stream task.
#[cfg(feature = "http3")]
struct H3StreamGuard {
    state: Arc<H3ConnState>,
}

#[cfg(feature = "http3")]
impl Drop for H3StreamGuard {
    fn drop(&mut self) {
        self.state.semaphore.add_permits(1);
    }
}

/// Handles a single HTTP/3 (QUIC) connection and dispatches its request streams through [`ConnectionHandler`].
#[cfg(feature = "http3")]
async fn handle_h3_connection(
    connecting: quinn::Incoming,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    server_name: &str,
    live_oid_mapping: Arc<ArcSwap<HashMap<String, UserRole>>>,
    cancel_token: CancellationToken,
    drain_timeout: Duration,
    pki_base_oid: Option<Arc<[u64]>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let connection = connecting.await?;
    let peer_addr = connection.remote_address();
    let handshake_data = connection
        .handshake_data()
        .and_then(|hd| hd.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    let negotiated_sni: Option<Arc<str>> = handshake_data
        .as_ref()
        .and_then(|d| d.server_name.as_deref())
        .map(Arc::<str>::from);
    if ServerMetrics::for_server(server_name).allows_server_log_level(tracing::Level::INFO)
        && tracing::enabled!(target: "praeco::tls", tracing::Level::INFO)
    {
        let negotiated_alpn = handshake_data
            .as_ref()
            .and_then(|d| d.protocol.as_deref())
            .map(common::sanitize_alpn_bytes)
            .unwrap_or(std::borrow::Cow::Borrowed("none"));
        info!(
            target: "praeco::tls",
            server = %server_name,
            role = "server",
            transport = "quic",
            peer = %peer_addr,
            sni = %negotiated_sni.as_deref().unwrap_or("-"),
            tls_version = "TLSv1_3",
            alpn = %negotiated_alpn,
            "QUIC/TLS handshake negotiated"
        );
    }

    let client_meta = {
        let peer_identity = connection.peer_identity();
        let client_certs = peer_identity.as_ref().and_then(|identity| {
            identity
                .downcast_ref::<Vec<rustls_pki_types::CertificateDer<'static>>>()
                .map(|v| v.as_slice())
        });
        extract_client_metadata_with_base(client_certs, pki_base_oid.as_deref())
    };

    let conn_state = Arc::new(H3ConnState {
        handler: ConnectionHandler::with_dynamic_stack_and_oids(
            dynamic_stack,
            peer_addr,
            client_meta.oids,
            client_meta.pem,
            client_meta.san,
            live_oid_mapping,
        )
        .with_expected_sni(negotiated_sni),
        semaphore: tokio::sync::Semaphore::new(MAX_CONCURRENT_H3_STREAMS as usize),
    });

    let h3_conn = h3_quinn::Connection::new(connection);
    let mut h3_server: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
        h3::server::Connection::new(h3_conn).await?;

    // Local abort-handle buffer swept lazily once per window so finished stream tasks never
    // wake the accept loop, while stuck tasks are still aborted if `drain_timeout` expires.
    let mut active_aborts: Vec<tokio::task::AbortHandle> =
        Vec::with_capacity((MAX_CONCURRENT_H3_STREAMS as usize) * 2);

    loop {
        tokio::select! {
            _ = cancel_token.cancelled() => {
                // Tell the client to stop opening requests; in-flight ones are drained below.
                if let Err(e) = h3_server.shutdown(0).await {
                    trace!("{}: H3 GOAWAY failed: {:?}", server_name, e);
                }
                break;
            }
            accepted = h3_server.accept() => match accepted {
                Ok(Some(resolver)) => {
                    match conn_state.semaphore.try_acquire() {
                        Ok(permit) => permit.forget(),
                        Err(_) => {
                            warn!(
                                "{}: Max concurrent H3 streams reached ({}), shedding request",
                                server_name, MAX_CONCURRENT_H3_STREAMS
                            );
                            continue;
                        }
                    }

                    if active_aborts.len() >= MAX_CONCURRENT_H3_STREAMS as usize {
                        active_aborts.retain(|h| !h.is_finished());
                    }

                    let guard = H3StreamGuard {
                        state: Arc::clone(&conn_state),
                    };

                    let jh = tokio::spawn(async move {
                        const H3_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
                        let guard = guard;
                        match tokio::time::timeout(
                            H3_HEADER_READ_TIMEOUT,
                            resolver.resolve_request(),
                        )
                        .await
                        {
                            Ok(Ok((req, stream))) => {
                                let (mut sender, receiver) = stream.split();

                                let (parts, _) = req.into_parts();
                                let body = H3Body::new(receiver);
                                let hyper_req = Request::from_parts(parts, body.boxed());

                                match guard.state.handler.handle_ref(hyper_req).await {
                                    Ok(res) => {
                                        let (res_parts, mut res_body) = res.into_parts();
                                        if let Err(e) = sender
                                            .send_response(Response::from_parts(res_parts, ()))
                                            .await
                                        {
                                            warn!("H3 send_response error: {e}");
                                            return;
                                        }

                                        while let Some(frame_res) = res_body.frame().await {
                                            match frame_res {
                                                Ok(frame) => {
                                                    let frame = match frame.into_data() {
                                                        Ok(data) => {
                                                            if let Err(e) =
                                                                sender.send_data(data).await
                                                            {
                                                                warn!("H3 send_data error: {e}");
                                                                return;
                                                            }
                                                            continue;
                                                        }
                                                        Err(f) => f,
                                                    };
                                                    if let Ok(trailers) = frame.into_trailers()
                                                        && let Err(e) =
                                                            sender.send_trailers(trailers).await
                                                    {
                                                        warn!("H3 send_trailers error: {e}");
                                                        return;
                                                    }
                                                }
                                                Err(e) => {
                                                    error!("H3 Response body stream error: {:?}", e);
                                                    break;
                                                }
                                            }
                                        }
                                        if let Err(e) = sender.finish().await {
                                            trace!("H3 stream finish notice: {e}");
                                        }
                                    }
                                    Err(e) => {
                                        error!("H3 handler error: {e}");
                                        let mut err_resp = Response::new(());
                                        *err_resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                                        if let Err(send_err) = sender.send_response(err_resp).await {
                                            warn!(
                                                "H3 failed sending 500 fallback response: {send_err}"
                                            );
                                            return;
                                        }
                                        if let Err(fin_err) = sender.finish().await {
                                            trace!("H3 fallback finish notice: {fin_err}");
                                        }
                                    }
                                }
                            }
                            Ok(Err(e)) => error!("H3 Request Error: {e}"),
                            Err(_) => {
                                warn!(
                                    "H3 request header read timeout after {:?}",
                                    H3_HEADER_READ_TIMEOUT
                                );
                            }
                        }
                    });
                    active_aborts.push(jh.abort_handle());
                }
                Ok(None) | Err(_) => break,
            }
        }
    }

    // Let in-flight request streams finish; `h3_server` stays alive until they are done
    // because dropping it closes the QUIC connection.
    if tokio::time::timeout(
        drain_timeout,
        conn_state.semaphore.acquire_many(MAX_CONCURRENT_H3_STREAMS),
    )
    .await
    .is_err()
    {
        active_aborts.retain(|h| !h.is_finished());
        if !active_aborts.is_empty() {
            warn!(
                "{}: H3 stream did not finish within {:?}; aborting {} remaining task(s)",
                server_name,
                drain_timeout,
                active_aborts.len()
            );
            for handle in &active_aborts {
                handle.abort();
            }
        }
    }
    drop(h3_server);
    Ok(())
}

/// Connects outbound to the configured Relay Server via TCP + mTLS and drives
/// `run_tunnel_over_stream` until the control plane closes or `cancel_token` fires.
#[cfg(feature = "relay")]
pub async fn run_tunnel(
    tunnel: TunnelConfig,
    tls_config: Arc<RustlsServerConfig>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    connection_tracker: Arc<ConnectionTracker>,
) -> Result<(), SrvError> {
    run_tunnel_with_timeout(
        tunnel,
        tls_config,
        dynamic_stack,
        cancel_token,
        server_name,
        oid_mapping,
        connection_tracker,
        CONNECTION_DRAIN_TIMEOUT,
    )
    .await
}

/// Like [`run_tunnel`], with an explicit `drain_timeout` for in-flight tunneled streams.
#[cfg(feature = "relay")]
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all, fields(server = %server_name, sni = %tunnel.sni_domain), err)]
pub async fn run_tunnel_with_timeout(
    tunnel: TunnelConfig,
    tls_config: Arc<RustlsServerConfig>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
) -> Result<(), SrvError> {
    let global_base: Option<Arc<[u64]>> = Config::try_global()
        .and_then(|c| c.parsed_pki_base_oid.as_deref().map(Arc::from));
    run_tunnel_with_timeout_and_base_oid(
        tunnel,
        tls_config,
        dynamic_stack,
        cancel_token,
        server_name,
        oid_mapping,
        connection_tracker,
        drain_timeout,
        global_base,
    )
    .await
}

/// Like [`run_tunnel_with_timeout`], but accepts an explicit `pki_base_oid`
/// instead of reading [`Config::try_global`].
#[cfg(feature = "relay")]
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all, fields(server = %server_name, sni = %tunnel.sni_domain), err)]
pub async fn run_tunnel_with_timeout_and_base_oid(
    tunnel: TunnelConfig,
    tls_config: Arc<RustlsServerConfig>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
    pki_base_oid: Option<Arc<[u64]>>,
) -> Result<(), SrvError> {
    let live_acceptor = Arc::new(ArcSwap::from_pointee(tokio_rustls::TlsAcceptor::from(
        tls_config,
    )));
    let live_oid_mapping = Arc::new(ArcSwap::new(oid_mapping));
    let live_pki_base_oid = Arc::new(ArcSwap::from_pointee(pki_base_oid));
    run_tunnel_with_dynamic_state(
        tunnel,
        live_acceptor,
        dynamic_stack,
        cancel_token,
        server_name,
        live_oid_mapping,
        connection_tracker,
        drain_timeout,
        live_pki_base_oid,
    )
    .await
}

#[cfg(feature = "relay")]
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all, fields(server = %server_name, sni = %tunnel.sni_domain), err)]
async fn run_tunnel_with_dynamic_state(
    tunnel: TunnelConfig,
    live_acceptor: Arc<ArcSwap<tokio_rustls::TlsAcceptor>>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    live_oid_mapping: Arc<ArcSwap<HashMap<String, UserRole>>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
    live_pki_base_oid: Arc<ArcSwap<Option<Arc<[u64]>>>>,
) -> Result<(), SrvError> {
    let connector = build_tunnel_tls_connector(&tunnel)?;

    let parsed_url = url::Url::parse(&tunnel.target_url)
        .map_err(|e| SrvError::Other(format!("Invalid tunnel target URL: {e}")))?;
    let relay_host = parsed_url.host_str().unwrap_or("localhost");
    let relay_port = parsed_url.port().unwrap_or(7001);

    let connect_timeout = Duration::from_secs(10);
    let tcp_stream = match tokio::time::timeout(
        connect_timeout,
        TcpStream::connect((relay_host, relay_port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return Err(SrvError::Other(format!(
                "Failed to connect to relay server at {relay_host}:{relay_port}: {e}"
            )));
        }
        Err(_) => {
            return Err(SrvError::Other(format!(
                "Connection to relay server at {relay_host}:{relay_port} timed out after 10s"
            )));
        }
    };

    let _ = common::configure_tcp_socket(
        &tcp_stream,
        true,
        Some(Duration::from_secs(30)),
        Some(Duration::from_secs(10)),
    );

    let domain = rustls::pki_types::ServerName::try_from(relay_host.to_string())
        .map_err(|e| SrvError::Other(format!("Invalid relay server hostname '{relay_host}': {e}")))?;

    let tls_stream = match tokio::time::timeout(connect_timeout, connector.connect(domain, tcp_stream)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return Err(SrvError::Other(format!(
                "TLS handshake with relay server at {relay_host}:{relay_port} failed: {e}"
            )));
        }
        Err(_) => {
            return Err(SrvError::Other(format!(
                "TLS handshake with relay server at {relay_host}:{relay_port} timed out after 10s"
            )));
        }
    };
    if ServerMetrics::for_server(server_name).allows_server_log_level(tracing::Level::INFO)
        && tracing::enabled!(target: "praeco::tls", tracing::Level::INFO)
    {
        let (_, session) = tls_stream.get_ref();
        let tls = common::TlsNegotiationSummary::from_common_state(session);
        info!(
            target: "praeco::tls",
            server = %server_name,
            role = "tunnel_client",
            transport = "tls",
            relay = %format_args!("{relay_host}:{relay_port}"),
            sni = %tunnel.sni_domain,
            tls_version = %tls.protocol_version,
            cipher_suite = %tls.cipher_suite,
            kx_group = %tls.kx_group,
            pqc = tls.is_pqc,
            alpn = %tls.alpn,
            handshake = %tls.handshake_kind,
            "Relay control-plane mTLS handshake negotiated"
        );
    }

    crate::stack::run_tunnel_over_stream_dynamic(
        tls_stream,
        &tunnel,
        live_acceptor,
        dynamic_stack,
        cancel_token,
        server_name,
        live_oid_mapping,
        connection_tracker,
        drain_timeout,
        live_pki_base_oid,
    )
    .await?;

    Ok(())
}

/// A running server instance managed by the mission-control hot-reload loop.
struct ActiveServer {
    /// Cancels the server (stops accepting and drains connections).
    cancel_token: CancellationToken,
    /// Configuration the instance was started with.
    config: Arc<ServerConfig>,
    /// Hot-swappable service stack.
    stack: Arc<ArcSwap<BoxedCloneService>>,
    /// Broadcasts live configuration and TLS/CRL updates to the running server on `SIGHUP`.
    reload_tx: tokio::sync::watch::Sender<ServerReloadUpdate>,
    /// Client PKI snapshot and session cache/ticketer handles preserved across compatible reloads (`P2-08`).
    tls_resumption: Option<PreservedTlsSessionState>,
    /// Resolves as soon as the server's listening sockets (or tunnel session)
    /// are released, even while slow connections are still draining.
    sockets_released: oneshot::Receiver<()>,
}

/// Spawns `start_single_server_reloadable` into `join_set` and returns a
/// receiver that resolves as soon as the server releases its listening sockets.
fn spawn_reloadable_server(
    join_set: &mut JoinSet<()>,
    config: Arc<ServerConfig>,
    cancel_token: CancellationToken,
    stack: Arc<ArcSwap<BoxedCloneService>>,
    reload_rx: tokio::sync::watch::Receiver<ServerReloadUpdate>,
    wait_for: Option<oneshot::Receiver<()>>,
) -> oneshot::Receiver<()> {
    let (released_tx, released_rx) = oneshot::channel();
    join_set.spawn(async move {
        if let Some(previous) = wait_for {
            let _ = previous.await;
        }
        start_single_server_reloadable(config, cancel_token, stack, Some(released_tx), reload_rx)
            .await;
    });
    released_rx
}

/// Performs a fail-closed reload dry-run against `registry` and atomically swaps active
/// stacks/listeners on success. On any validation or build error, the previous running
/// configuration remains completely intact (`S-02`).
async fn apply_config_reload(
    config_path: &str,
    registry: &crate::ServiceRegistry,
    active_servers: &mut HashMap<String, ActiveServer>,
    server_join_set: &mut JoinSet<()>,
) {
    info!(
        "Initiating hot-reload from '{}' (ServiceRegistry entries: {})...",
        config_path,
        registry.len()
    );

    // 1. Reload configuration from disk without modifying global CONFIG yet.
    let new_config = match Config::load_with_registry(config_path, Some(registry)) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to reload config, ignoring reload request: {:?}", e);
            return;
        }
    };

    info!(
        "Successfully parsed and validated new config from '{}'",
        config_path
    );

    // 2. DRY-RUN PASS: Build all service stacks and TLS configurations first.
    let mut reload_errors = Vec::new();
    let mut built_stacks = HashMap::new();

    for new_server in &new_config.servers {
        if !new_server.enabled {
            continue;
        }
        let server_config_arc = Arc::new(new_server.clone());

        let (built_tls, built_resumption) =
            if new_server.protocol == Protocol::Https || new_server.tunnel.is_some() {
                let prev_resumption = active_servers
                    .get(&new_server.name)
                    .and_then(|old| old.tls_resumption.as_ref());
                match build_rustls_config_preserving_sessions(new_server, prev_resumption) {
                    Ok((tls_cfg, next_resumption)) => {
                        (Some(Arc::new(tls_cfg)), Some(next_resumption))
                    }
                    Err(e) => {
                        error!(
                            "{}: FAILED to build TLS config (dry-run): {:?}",
                            new_server.name, e
                        );
                        reload_errors
                            .push((new_server.name.clone(), format!("TLS config error: {e}")));
                        continue;
                    }
                }
            } else {
                (None, None)
            };

        match build_service_stack_with_registry(&server_config_arc, registry) {
            Ok(svc) => {
                built_stacks.insert(
                    new_server.name.clone(),
                    (server_config_arc, svc, built_tls, built_resumption),
                );
            }
            Err(e) => {
                error!(
                    "{}: FAILED to build service stack (dry-run): {:?}",
                    new_server.name, e
                );
                reload_errors.push((new_server.name.clone(), e.to_string()));
            }
        }
    }

    #[cfg(feature = "cache-l2-dragonfly")]
    if let Err(e) = crate::validate_l2_cache_reload(new_config.cache.as_ref()).await {
        error!("[cache.l2]: FAILED dry-run validation: {:?}", e);
        reload_errors.push(("[cache.l2]".to_string(), e.to_string()));
    }

    if !reload_errors.is_empty() {
        error!(
            "Hot-reload aborted! {} server(s) failed dry-run validation:",
            reload_errors.len()
        );
        for (name, err) in &reload_errors {
            error!(" - {}: {}", name, err);
        }
        error!("Keeping previous configuration completely intact.");
        return;
    }

    // 3. APPLY PASS: Atomic config swap and diff/manage listeners.
    info!("Dry-run passed. Applying new configuration...");
    if let Some(prev_config) = Config::try_global() {
        if prev_config.log_stdout_enabled() != new_config.log_stdout_enabled() {
            warn!(
                previous = prev_config.log_stdout_enabled(),
                requested = new_config.log_stdout_enabled(),
                "Global 'log_stdout' changed on SIGHUP; process restart is required for tracing subscriber changes to take effect."
            );
        }
        if prev_config.log_dir != new_config.log_dir {
            warn!(
                previous = ?prev_config.log_dir,
                requested = ?new_config.log_dir,
                "Global 'log_dir' changed on SIGHUP; process restart is required for file logging changes to take effect."
            );
        }
    }
    Config::update_global(new_config.clone());
    #[cfg(feature = "cache-l2-dragonfly")]
    crate::reconcile_global_l2_cache(new_config.cache.as_ref()).await;
    let mut next_active_servers = HashMap::new();

    for (name, (server_config_arc, service_stack, built_tls, built_resumption)) in built_stacks {
        let new_server = &server_config_arc;
        let needs_restart = match active_servers.get(&name) {
            None => true,
            Some(old) => {
                old.config.ip != new_server.ip
                    || old.config.port != new_server.port
                    || old.config.protocol != new_server.protocol
                    || old.config.tunnel != new_server.tunnel
            }
        };

        if needs_restart {
            let wait_for = active_servers.remove(&name).and_then(|old| {
                info!(
                    "Stopping previous instance of '{}' for restart",
                    old.config.name
                );
                old.cancel_token.cancel();
                let same_bind = (old.config.ip == new_server.ip
                    && old.config.port == new_server.port)
                    || (old.config.tunnel.is_some() && new_server.tunnel.is_some());
                same_bind.then_some(old.sockets_released)
            });

            info!("Starting server '{}'...", new_server.name);
            let cancel_token = CancellationToken::new();
            let cancel_token_for_active = cancel_token.clone();
            let dynamic_stack = Arc::new(ArcSwap::from_pointee(service_stack));
            let (reload_tx, reload_rx) = tokio::sync::watch::channel(ServerReloadUpdate {
                config: server_config_arc.clone(),
                tls_config: built_tls,
            });

            let sockets_released = spawn_reloadable_server(
                server_join_set,
                server_config_arc.clone(),
                cancel_token,
                dynamic_stack.clone(),
                reload_rx,
                wait_for,
            );
            next_active_servers.insert(
                name,
                ActiveServer {
                    cancel_token: cancel_token_for_active,
                    config: server_config_arc,
                    stack: dynamic_stack,
                    reload_tx,
                    tls_resumption: built_resumption,
                    sockets_released,
                },
            );
        } else if let Some(mut active) = active_servers.remove(&name) {
            active.stack.store(Arc::new(service_stack));
            let _ = active.reload_tx.send(ServerReloadUpdate {
                config: server_config_arc.clone(),
                tls_config: built_tls,
            });
            info!(
                "Hot-swapped service stack, TLS/CRL, limits, and health checks for '{}'",
                new_server.name
            );

            active.config = server_config_arc;
            active.tls_resumption = built_resumption;
            next_active_servers.insert(name, active);
        }
    }

    // 4. Stop drained/removed listeners.
    for (_name, active) in active_servers.drain() {
        info!("Stopping server '{}'", active.config.name);
        active.cancel_token.cancel();
    }

    *active_servers = next_active_servers;
    info!("Hot-reload complete.");
}

/// Asynchronous mission-control loop managing server tasks, `SIGHUP` / `Notify` hot-reloads
/// against `registry`, and graceful shutdown via `shutdown_token`, `Ctrl-C`, or `SIGTERM`.
///
/// This allows both the standalone `praeco-rs` binary and embedded hybrid binaries to share
/// identical hot-reload and socket-draining behavior.
pub async fn run_with_config_registry_and_signals(
    config: Arc<Config>,
    config_path: impl Into<String>,
    registry: crate::ServiceRegistry,
    shutdown_token: CancellationToken,
    reload_notify: Option<Arc<tokio::sync::Notify>>,
) -> Result<(), anyhow::Error> {
    let config_path = config_path.into();

    #[cfg(feature = "cache-l2-dragonfly")]
    crate::reconcile_global_l2_cache(config.cache.as_ref()).await;

    let mut server_join_set = JoinSet::new();
    let mut active_servers: HashMap<String, ActiveServer> = HashMap::new();

    for server_config in &config.servers {
        if !server_config.enabled {
            continue;
        }

        let cancel_token = CancellationToken::new();
        let server_config_arc = Arc::new(server_config.clone());

        let (initial_tls, initial_resumption) =
            if server_config.protocol == Protocol::Https || server_config.tunnel.is_some() {
                match build_rustls_config_preserving_sessions(&server_config_arc, None) {
                    Ok((tls_cfg, resumption)) => (Some(Arc::new(tls_cfg)), Some(resumption)),
                    Err(e) => {
                        error!(
                            "{}: Failed to build initial TLS config: {:?}",
                            server_config.name, e
                        );
                        continue;
                    }
                }
            } else {
                (None, None)
            };

        let service_stack = match build_service_stack_with_registry(&server_config_arc, &registry) {
            Ok(svc) => svc,
            Err(e) => {
                error!(
                    "{}: Failed to build initial service stack: {:?}",
                    server_config.name, e
                );
                continue;
            }
        };
        let dynamic_stack = Arc::new(ArcSwap::from_pointee(service_stack));
        let (reload_tx, reload_rx) = tokio::sync::watch::channel(ServerReloadUpdate {
            config: server_config_arc.clone(),
            tls_config: initial_tls,
        });

        let sockets_released = spawn_reloadable_server(
            &mut server_join_set,
            server_config_arc.clone(),
            cancel_token.clone(),
            dynamic_stack.clone(),
            reload_rx,
            None,
        );
        active_servers.insert(
            server_config.name.clone(),
            ActiveServer {
                cancel_token,
                config: server_config_arc,
                stack: dynamic_stack,
                reload_tx,
                tls_resumption: initial_resumption,
                sockets_released,
            },
        );
    }

    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    loop {
        #[cfg(unix)]
        let sigterm_fut = sigterm.recv();
        #[cfg(not(unix))]
        let sigterm_fut = std::future::pending::<Option<()>>();

        #[cfg(unix)]
        let sighup_fut = sighup.recv();
        #[cfg(not(unix))]
        let sighup_fut = std::future::pending::<Option<()>>();

        let notify_fut = async {
            match reload_notify.as_ref() {
                Some(n) => n.notified().await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            _ = shutdown_token.cancelled() => {
                info!("Shutdown signal received (CancellationToken). Starting graceful shutdown...");
                break;
            }
            _ = tokio::signal::ctrl_c() => {
                info!("Shutdown signal received (Ctrl+C). Starting graceful shutdown...");
                break;
            }
            _ = sigterm_fut => {
                info!("Shutdown signal received (SIGTERM). Starting graceful shutdown...");
                break;
            }
            _ = sighup_fut => {
                info!("Received SIGHUP signal.");
                apply_config_reload(&config_path, &registry, &mut active_servers, &mut server_join_set).await;
            }
            _ = notify_fut => {
                info!("Received programmatic reload notification.");
                apply_config_reload(&config_path, &registry, &mut active_servers, &mut server_join_set).await;
            }
        }
    }

    for (_, active) in active_servers {
        active.cancel_token.cancel();
    }

    while let Some(res) = server_join_set.join_next().await {
        if let Err(e) = res {
            error!("Server task panicked or failed prematurely: {:?}", e);
        }
    }

    #[cfg(feature = "cache-l2-dragonfly")]
    crate::shutdown_global_l2_cache().await;

    info!("All servers shut down cleanly.");
    Ok(())
}

/// Runs all enabled servers with `Config.toml` hot-reload (`SIGHUP`) and graceful shutdown
/// support, resolving `service = "Web"` and `backend_type = "web"` handlers from `registry`.
///
/// # Errors
///
/// Returns an error if OS signal handlers fail to register.
pub async fn run_with_config_and_registry(
    config: Arc<Config>,
    config_path: impl Into<String>,
    registry: crate::ServiceRegistry,
) -> Result<(), anyhow::Error> {
    run_with_config_registry_and_signals(
        config,
        config_path,
        registry,
        CancellationToken::new(),
        None,
    )
    .await
}

/// Distinct `FormatFields` newtype for the file `fmt::Layer` so its `FormattedFields<N>`
/// span extension does not collide with `stdout_layer`'s `FormattedFields<DefaultFields>`
/// (which otherwise causes `on_record` to append recorded fields like `traceparent` twice
/// and leaks ANSI escapes into the file log).
#[cfg(feature = "cli")]
#[derive(Default)]
struct FileFormatFields(tracing_subscriber::fmt::format::DefaultFields);

#[cfg(feature = "cli")]
impl<'writer> tracing_subscriber::fmt::FormatFields<'writer> for FileFormatFields {
    fn format_fields<R: tracing_subscriber::field::RecordFields>(
        &self,
        writer: tracing_subscriber::fmt::format::Writer<'writer>,
        fields: R,
    ) -> std::fmt::Result {
        self.0.format_fields(writer, fields)
    }
}

/// Returns the default `EnvFilter` directive when `RUST_LOG` is unset.
#[cfg(feature = "cli")]
fn default_env_filter_directive(config: &Config) -> &'static str {
    config
        .log_level
        .map_or("info", crate::configuration::LogLevel::as_str)
}

/// Span extension caching the owning server name captured from a span's `server` field.
#[cfg(feature = "cli")]
#[derive(Clone, Debug)]
struct ServerSpanTag(String);

/// Extracts a `server` field from span attributes or event fields (handling both `&str` and `%Display`).
#[cfg(feature = "cli")]
struct ServerFieldVisitor(Option<String>);

#[cfg(feature = "cli")]
impl tracing::field::Visit for ServerFieldVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "server" && !value.is_empty() {
            self.0 = Some(value.to_string());
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "server" {
            let formatted = format!("{value:?}");
            let trimmed = formatted.trim_matches('"');
            if !trimmed.is_empty() {
                self.0 = Some(trimmed.to_string());
            }
        }
    }
}

/// Per-layer `tracing` filter enforcing `[[Server]].log_level` overrides on both
/// events carrying a `server` field (e.g. `praeco::tls`) and events inside a `server` span.
///
/// When no server defines a custom `log_level` override, `has_per_server_log_level_overrides()`
/// short-circuits immediately so global filtering incurs negligible overhead.
#[cfg(feature = "cli")]
#[derive(Clone, Copy, Default)]
struct PerServerLogFilter;

#[cfg(feature = "cli")]
impl<S> tracing_subscriber::layer::Filter<S> for PerServerLogFilter
where
    S: tracing::Subscriber + for<'lookup> tracing_subscriber::registry::LookupSpan<'lookup>,
{
    fn enabled(
        &self,
        meta: &tracing::Metadata<'_>,
        cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        if !meta.is_event() || !ServerMetrics::has_per_server_log_level_overrides() {
            return true;
        }
        if let Some(span_ref) = cx.lookup_current() {
            for scope_span in span_ref.scope() {
                if let Some(tag) = scope_span.extensions().get::<ServerSpanTag>() {
                    return ServerMetrics::for_server(&tag.0)
                        .allows_server_log_level(*meta.level());
                }
            }
        }
        true
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        if !ServerMetrics::has_per_server_log_level_overrides() {
            return true;
        }
        let level = *event.metadata().level();
        let mut visitor = ServerFieldVisitor(None);
        event.record(&mut visitor);
        if let Some(server_name) = visitor.0 {
            return ServerMetrics::for_server(&server_name).allows_server_log_level(level);
        }
        if let Some(scope) = cx.event_scope(event) {
            for span in scope {
                if let Some(tag) = span.extensions().get::<ServerSpanTag>() {
                    return ServerMetrics::for_server(&tag.0).allows_server_log_level(level);
                }
            }
        }
        true
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = ServerFieldVisitor(None);
        attrs.record(&mut visitor);
        if let Some(server_name) = visitor.0
            && let Some(span) = ctx.span(id)
        {
            span.extensions_mut().replace(ServerSpanTag(server_name));
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = ServerFieldVisitor(None);
        values.record(&mut visitor);
        if let Some(server_name) = visitor.0
            && let Some(span) = ctx.span(id)
        {
            span.extensions_mut().replace(ServerSpanTag(server_name));
        }
    }
}

/// Configures the global tracing subscriber for stdout, optional rolling file logging, and
/// optional OpenTelemetry (`OTLP`) export.
///
/// Returns an optional `WorkerGuard` (which flushes async file logs when dropped) and an
/// optional `SdkTracerProvider` (which should be shut down on exit).
#[cfg(feature = "cli")]
pub fn setup_tracing(
    config: &Config,
) -> Result<
    (
        Option<tracing_appender::non_blocking::WorkerGuard>,
        Option<opentelemetry_sdk::trace::SdkTracerProvider>,
    ),
    anyhow::Error,
> {
    use anyhow::Context as _;
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_otlp::WithExportConfig as _;
    use opentelemetry_sdk::Resource;
    use opentelemetry_sdk::trace::SdkTracerProvider;
    use tracing_appender::rolling::RollingFileAppender;
    use tracing_subscriber::{
        EnvFilter, Layer as _, Registry, filter::FilterExt as _, fmt, layer::SubscriberExt as _,
    };

    let log_dir = config.log_dir.as_deref();
    let log_stdout = config.log_stdout_enabled();
    let enable_otlp = config.enable_opentelemetry.unwrap_or(false);
    let jaeger_endpoint = config
        .jaeger_endpoint
        .as_deref()
        .unwrap_or("http://localhost:4317");
    let otel_log_level = config.otel_log_level.as_deref().unwrap_or("info");
    let otel_sample_ratio = config.otel_sample_ratio.unwrap_or(1.0);

    let default_directive = default_env_filter_directive(config);
    let stdout_layer = log_stdout.then(|| {
        let console_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(default_directive))
            .and(PerServerLogFilter);
        fmt::layer().with_ansi(true).with_filter(console_filter)
    });

    let (telemetry_layer, tracer_provider) = if enable_otlp {
        let telemetry_filter = EnvFilter::new(otel_log_level);
        let sampler = if (otel_sample_ratio - 1.0).abs() < f64::EPSILON {
            opentelemetry_sdk::trace::Sampler::AlwaysOn
        } else {
            opentelemetry_sdk::trace::Sampler::ParentBased(Box::new(
                opentelemetry_sdk::trace::Sampler::TraceIdRatioBased(otel_sample_ratio),
            ))
        };

        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_tonic()
            .with_endpoint(jaeger_endpoint)
            .build()
            .context("Failed to initialize OTLP exporter")?;

        let resource = Resource::builder().with_service_name("praeco-rs").build();

        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_sampler(sampler)
            .with_resource(resource)
            .build();

        opentelemetry::global::set_tracer_provider(provider.clone());
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );

        let tracer = provider.tracer("praeco-rs");
        let layer = tracing_opentelemetry::layer()
            .with_tracer(tracer)
            .with_filter(telemetry_filter);
        (Some(layer), Some(provider))
    } else {
        (None, None)
    };

    let (file_layer, guard) = if let Some(dir) = log_dir {
        let file_appender = RollingFileAppender::builder()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix("praeco")
            .filename_suffix("log")
            .build(dir)?;

        let (non_blocking_appender, guard) = tracing_appender::non_blocking(file_appender);

        let file_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(default_directive))
            .and(PerServerLogFilter);
        let file_layer = fmt::layer()
            .fmt_fields(FileFormatFields::default())
            .with_ansi(false)
            .with_writer(non_blocking_appender)
            .with_filter(file_filter);
        (Some(file_layer), Some(guard))
    } else {
        (None, None)
    };

    // When every sink is disabled (`log_stdout = false`, no `log_dir`, no OTLP),
    // install `NoSubscriber` rather than an unfiltered empty `Registry` so all
    // callsites cache `Interest::never()` with zero span-slab allocations.
    if telemetry_layer.is_none() && stdout_layer.is_none() && file_layer.is_none() {
        tracing::subscriber::set_global_default(tracing::subscriber::NoSubscriber::default())?;
        return Ok((None, None));
    }

    let subscriber = Registry::default()
        .with(telemetry_layer)
        .with(stdout_layer)
        .with(file_layer);

    tracing::subscriber::set_global_default(subscriber)?;

    Ok((guard, tracer_provider))
}

/// Resolves the Praeco configuration file path from process CLI arguments,
/// `PRAECO_CONFIG`/`CONFIG_DIR` environment variables, working directory, or
/// `/etc/praeco/Config.toml` via [`common::config_path::resolve_config_path`].
#[cfg(feature = "cli")]
fn resolve_cli_config_path() -> Result<String, anyhow::Error> {
    common::config_path::resolve_config_path(&common::config_path::ConfigPathSpec {
        specific_env_var: "PRAECO_CONFIG",
        config_dir_subdir: "praeco",
        default_filename: "Config.toml",
        local_candidates: &["Config.toml"],
        system_fallback: std::path::Path::new("/etc/praeco/Config.toml"),
    })
    .map_err(anyhow::Error::from)
}

/// Shared CLI entry point for both the standard `praeco-rs` binary and custom
/// hybrid Rust applications integrating with `Config.toml` (`features = ["cli"]`).
///
/// # Registry Modes
///
/// - **Pure declarative proxy/edge mode (empty registry):** Pass an empty
///   [`ServiceRegistry::new()`](crate::ServiceRegistry::new) (or
///   [`ServiceRegistry::default()`](crate::ServiceRegistry::default)), matching what the
///   bundled `praeco-rs` binary does in `src/server.rs`. All `Config.toml` server and
///   local router backends (`rest`, `grpc_passthrough`, `grpc_transcoding`, `aggregate`,
///   `static_files`, `redirect`, `mock`, `admin`, `idp`) remain available.
/// - **Hybrid application mode (populated registry):** Populate a
///   [`ServiceRegistry`](crate::ServiceRegistry) via `register_web` *(feature `web`)*,
///   `register_service`, or `register_service_with_rules` before calling this function so
///   `Config.toml` can bind `service = "Web"` (`web_handler = "..."`) or
///   `backend_type = "web"` (`handler = "..."`) to your in-process handlers. Every
///   subsequent `SIGHUP` dry-run reload validates updated `Config.toml` files against
///   the same registry.
///
/// # Startup & Lifecycle Sequence
///
/// 1. Records process start time (`init_process_start_time`) for `/_admin` telemetry.
/// 2. Resolves the configuration path via CLI (`-c`/`--config <PATH>`, `--config=<PATH>`,
///    or positional `argv[1]`), `PRAECO_CONFIG`, `CONFIG_DIR`, local `Config.toml`, or
///    `/etc/praeco/Config.toml` (defaulting to `"Config.toml"`).
/// 3. Installs `rustls` `aws-lc-rs` as the process default crypto provider if unset.
/// 4. Loads, validates, and resolves `Config.toml` (and `includes`) against `registry`
///    via [`Config::init_with_registry`].
/// 5. Builds a multi-threaded Tokio runtime sized by `config.tokio_threads` (falling back
///    to `num_cpus::get()` when `0` or unset).
/// 6. Initializes `tracing` stdout/file subscribers and optional OpenTelemetry OTLP export.
/// 7. Executes [`run_with_config_and_registry`] until `SIGINT`/`SIGTERM` shutdown and
///    flushes any active OTLP `SdkTracerProvider` before exiting.
///
/// When embedding `praeco-rs` without the `cli` feature (`default-features = false`), use
/// [`run_with_config_and_registry`] or [`run_servers_with_registry`] inside your own
/// Tokio runtime instead.
///
/// # Errors
///
/// Returns an error if CLI config flags are invalid, if `Config.toml` cannot be loaded or
/// fails fail-closed schema, certificate, or `ServiceRegistry` handler validation, if the
/// Tokio runtime or tracing subscriber fails to initialize, or if OS signal / listener setup
/// fails.
///
/// # Examples
///
/// Pure declarative mode with an empty registry:
///
/// ```rust,no_run
/// fn main() -> anyhow::Result<()> {
///     let empty_registry = praeco_rs::ServiceRegistry::new();
///     praeco_rs::run_cli_with_registry(empty_registry)
/// }
/// ```
///
/// Hybrid mode registering an in-process `WebRouter` *(requires `features = ["cli", "web"]`)*:
///
/// ```rust,ignore
/// use praeco_rs::{ServiceRegistry, run_cli_with_registry};
/// use praeco_rs::web::WebRouter;
///
/// fn main() -> anyhow::Result<()> {
///     let router = WebRouter::new().get("/hello", || async { "Hello from Rust\n" })?;
///     let mut registry = ServiceRegistry::new();
///     registry.register_web("hello_app", router)?;
///     run_cli_with_registry(registry)
/// }
/// ```
#[cfg(feature = "cli")]
pub fn run_cli_with_registry(registry: crate::ServiceRegistry) -> Result<(), anyhow::Error> {
    use anyhow::Context as _;

    crate::middleware::admin::init_process_start_time();
    let arg = resolve_cli_config_path()?;

    if rustls::crypto::CryptoProvider::get_default().is_none() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .map_err(|_| anyhow::anyhow!("Failed to install rustls crypto provider"))?;
    }

    let config = Config::init_with_registry(&arg, Some(&registry))?;

    let tokio_threads = config
        .tokio_threads
        .filter(|&n| n > 0)
        .unwrap_or_else(num_cpus::get);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(tokio_threads)
        .enable_all()
        .build()
        .context("Failed to build Tokio runtime")?;

    let _rt_guard = runtime.enter();

    let (_tracing_guard, tracer_provider) = setup_tracing(&config)?;

    info!(
        "Configuration loaded from: {} ({} servers, {} registered handlers)",
        arg,
        config.servers.len(),
        registry.len()
    );

    let res = runtime.block_on(run_with_config_and_registry(config, arg, registry));
    if let Some(provider) = tracer_provider {
        let _ = provider.shutdown();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configuration::UpstreamNode;
    use crate::middleware::EchoService;
    use crate::stack::build_service_stack;
    use crate::{BoxCloneSyncServiceExt, build_rustls_config};
    use hyper::Response;
    use std::sync::Once;
    use tokio::net::TcpStream;

    static INIT_CRYPTO: Once = Once::new();

    fn ensure_crypto_provider() {
        INIT_CRYPTO.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    #[test]
    fn test_parse_grpc_health_score_valid_and_invalid_frames() {
        // Valid 1-byte varint score = 100 (0x64)
        assert_eq!(parse_grpc_health_score(&[0, 0, 0, 0, 2, 0x08, 100]), Some(100));
        // Valid 2-byte varint score = 300 (0xAC 0x02)
        assert_eq!(
            parse_grpc_health_score(&[0, 0, 0, 0, 3, 0x08, 0xAC, 0x02]),
            Some(300)
        );
        // Zero score parses cleanly (caller treats 0 as unhealthy)
        assert_eq!(parse_grpc_health_score(&[0, 0, 0, 0, 2, 0x08, 0]), Some(0));
        // Truncated header / payload / wrong field tag
        assert_eq!(parse_grpc_health_score(&[0, 0, 0, 0]), None);
        assert_eq!(parse_grpc_health_score(&[0, 0, 0, 0, 5, 0x08, 1]), None);
        assert_eq!(parse_grpc_health_score(&[0, 0, 0, 0, 2, 0x10, 100]), None);
        // Unterminated varint
        assert_eq!(parse_grpc_health_score(&[0, 0, 0, 0, 2, 0x08, 0x80]), None);
    }

    #[test]
    fn test_parse_rest_health_score_valid_and_invalid_json() {
        assert_eq!(parse_rest_health_score(br#"{"score": 85}"#), Some(85));
        assert_eq!(parse_rest_health_score(br#"{"score": 0}"#), Some(0));
        assert_eq!(parse_rest_health_score(br#"{"status": "ok"}"#), None);
        assert_eq!(parse_rest_health_score(br#"{"score": "100"}"#), None);
        assert_eq!(parse_rest_health_score(b"not-json"), None);
    }

    #[test]
    fn test_record_health_check_failure_transitions_and_refreshes_timestamp() {
        let node = UpstreamNode::new("http://127.0.0.1:9999".parse().unwrap());
        node.current_score
            .store(90, std::sync::atomic::Ordering::Relaxed);
        assert!(node.is_alive.load(std::sync::atomic::Ordering::Relaxed));

        let mut logged = false;
        record_health_check_failure(&node, || logged = true);
        assert!(logged);
        assert!(!node.is_alive.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(
            node.current_score
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        let mut logged_second = false;
        record_health_check_failure(&node, || logged_second = true);
        assert!(!logged_second);
        assert!(
            node.last_failure_time
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0
        );
    }

    #[tokio::test]
    async fn test_start_single_server_missing_static_name_exits_cleanly() {
        let mut cfg: Config = toml::from_str(
            r#"
            [[Server]]
            name = "unfinalized"
            ip = "127.0.0.1"
            port = 0
            protocol = "http"
            service = "Echo"
            enabled = true

            [Server.Layers]
            enabled = []
        "#,
        )
        .expect("valid TOML");
        let srv = Arc::new(cfg.servers.pop().unwrap());
        assert!(srv.static_name.is_none());

        let stack = Arc::new(ArcSwap::from_pointee(
            EchoService::new("unfinalized").boxed_clone_sync(),
        ));
        let token = CancellationToken::new();
        // Should return immediately without panicking.
        start_single_server(srv, token, stack).await;
    }

    #[tokio::test]
    async fn test_run_dual_stack_bind_conflict_returns_err() {
        ensure_crypto_provider();
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = occupied.local_addr().unwrap();

        let pki = common::test_pki::TestPki::new();
        let cert_pem = common::test_pki::TestPki::s(&pki.praeco_public_pem);
        let cert_key = common::test_pki::TestPki::s(&pki.praeco_public_key);

        let mut cfg: Config = toml::from_str(&format!(
            r#"
            [[Server]]
            name = "dual_conflict"
            ip = "127.0.0.1"
            port = 1337
            protocol = "https"
            service = "Echo"
            enabled = true

            [Server.server_certs]
            ssl_certificate = "{cert_pem}"
            ssl_certificate_key = "{cert_key}"

            [Server.Layers]
            enabled = []
        "#,
        ))
        .expect("valid TOML");
        cfg.servers[0].finalize().unwrap();

        let tls_cfg = build_rustls_config(&cfg.servers[0]).unwrap();
        let stack = Arc::new(ArcSwap::from_pointee(
            EchoService::new("dual_conflict").boxed_clone_sync(),
        ));
        let tracker = Arc::new(ConnectionTracker::new(16, 16));
        let token = CancellationToken::new();

        let res = run_dual_stack(
            addr,
            tls_cfg,
            stack,
            token.clone(),
            "dual_conflict",
            Arc::new(HashMap::new()),
            tracker,
        )
        .await;
        token.cancel();
        assert!(res.is_err(), "occupied TCP port must surface bind error");
    }

    #[cfg(feature = "relay")]
    #[tokio::test]
    async fn test_run_tunnel_invalid_url_and_unreachable_relay_return_srv_error() {
        ensure_crypto_provider();
        let pki = common::test_pki::TestPki::new();
        let pub_pem = common::test_pki::TestPki::s(&pki.praeco_public_pem);
        let pub_key = common::test_pki::TestPki::s(&pki.praeco_public_key);
        let cli_pem = common::test_pki::TestPki::s(&pki.praeco_client_pem);
        let cli_key = common::test_pki::TestPki::s(&pki.praeco_client_key);
        let ca_pem = common::test_pki::TestPki::s(&pki.public_ca_pem);
        let mut cfg: Config = toml::from_str(&format!(
            r#"
            [[Server]]
            name = "tunnel_err"
            protocol = "https"
            service = "Echo"
            enabled = true

            [Server.server_certs]
            ssl_certificate = "{pub_pem}"
            ssl_certificate_key = "{pub_key}"

            [Server.tunnel]
            target_url = "not a valid url"
            sni_domain = "api.example.test"
            client_cert_path = "{cli_pem}"
            client_key_path = "{cli_key}"
            ca_cert_path = "{ca_pem}"

            [Server.Layers]
            enabled = []
        "#,
        ))
        .expect("valid TOML");
        cfg.servers[0].finalize().unwrap();

        let tls_cfg = Arc::new(build_rustls_config(&cfg.servers[0]).unwrap());
        let stack = Arc::new(ArcSwap::from_pointee(
            EchoService::new("tunnel_err").boxed_clone_sync(),
        ));
        let tracker = Arc::new(ConnectionTracker::new(16, 16));

        // 1. Invalid URL
        let bad_tunnel = cfg.servers[0].tunnel.clone().unwrap();
        let err_url = run_tunnel(
            bad_tunnel,
            tls_cfg.clone(),
            stack.clone(),
            CancellationToken::new(),
            "tunnel_err",
            Arc::new(HashMap::new()),
            tracker.clone(),
        )
        .await
        .unwrap_err();
        assert!(err_url.to_string().contains("Invalid tunnel target URL"));

        // 2. Unreachable relay port
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let mut unreachable_tunnel = cfg.servers[0].tunnel.clone().unwrap();
        unreachable_tunnel.target_url = format!("https://127.0.0.1:{dead_port}");
        let err_conn = run_tunnel(
            unreachable_tunnel,
            tls_cfg,
            stack,
            CancellationToken::new(),
            "tunnel_err",
            Arc::new(HashMap::new()),
            tracker,
        )
        .await
        .unwrap_err();
        assert!(
            err_conn
                .to_string()
                .contains("Failed to connect to relay server")
        );
    }

    #[tokio::test]
    async fn test_spawn_router_health_checks_no_router_params_is_noop() {
        let mut cfg: Config = toml::from_str(
            r#"
            [[Server]]
            name = "echo_only"
            ip = "127.0.0.1"
            port = 0
            protocol = "http"
            service = "Echo"
            enabled = true

            [Server.Layers]
            enabled = []
        "#,
        )
        .expect("valid TOML");
        cfg.servers[0].finalize().unwrap();
        let srv = Arc::new(cfg.servers.pop().unwrap());
        let token = CancellationToken::new();
        spawn_router_health_checks(&srv, token.clone());
        token.cancel();
    }

    /// Picks a loopback address whose port is currently free on TCP and UDP.
    async fn reserve_dual_stack_addr() -> SocketAddr {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let udp = std::net::UdpSocket::bind(addr).unwrap();
        drop(udp);
        drop(tcp);
        addr
    }

    /// Builds a finalized HTTPS Echo server config bound to `127.0.0.1:{port}`.
    fn echo_https_server(
        pki: &common::test_pki::TestPki,
        name: &str,
        port: u16,
    ) -> Arc<ServerConfig> {
        let cert_pem = common::test_pki::TestPki::s(&pki.praeco_public_pem);
        let cert_key = common::test_pki::TestPki::s(&pki.praeco_public_key);
        let mut cfg: Config = toml::from_str(&format!(
            r#"
            [[Server]]
            name = "{name}"
            ip = "127.0.0.1"
            port = {port}
            protocol = "https"
            service = "Echo"
            enabled = true

            [Server.server_certs]
            ssl_certificate = "{cert_pem}"
            ssl_certificate_key = "{cert_key}"

            [Server.Layers]
            enabled = []
        "#
        ))
        .expect("valid TOML");
        cfg.servers[0].finalize().unwrap();
        Arc::new(cfg.servers.pop().unwrap())
    }

    /// Waits (briefly) until the UDP socket of a closed QUIC endpoint is released.
    ///
    /// The endpoint driver task releases the socket asynchronously after the endpoint
    /// was dropped, so a short poll avoids a flaky immediate re-bind.
    async fn assert_udp_released(addr: SocketAddr) {
        for _ in 0..40 {
            if std::net::UdpSocket::bind(addr).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("UDP port {addr} was not released");
    }

    #[cfg(feature = "http3")]
    #[tokio::test]
    async fn test_spawn_dual_stack_partial_bind_failure_leaks_no_listener() {
        ensure_crypto_provider();
        let pki = common::test_pki::TestPki::new();
        let addr = reserve_dual_stack_addr().await;
        // Occupy only the UDP side: the TCP bind succeeds first, the QUIC bind then fails.
        let _udp_blocker = std::net::UdpSocket::bind(addr).unwrap();

        let srv = echo_https_server(&pki, "dual_partial", addr.port());
        let tls_cfg = build_rustls_config(&srv).unwrap();
        let stack = Arc::new(ArcSwap::from_pointee(
            EchoService::new("dual_partial").boxed_clone_sync(),
        ));
        let token = CancellationToken::new();

        let res = spawn_dual_stack(
            addr,
            tls_cfg,
            stack,
            token.clone(),
            "dual_partial",
            Arc::new(HashMap::new()),
            Arc::new(ConnectionTracker::new(16, 16)),
        )
        .await;
        assert!(res.is_err(), "occupied UDP port must surface a bind error");

        // The TCP listener must not be left behind in a detached accept loop.
        TcpListener::bind(addr)
            .await
            .expect("TCP port must be released after a failed dual-stack start");
        token.cancel();
    }

    #[tokio::test]
    async fn test_start_single_server_https_returns_only_after_sockets_released() {
        ensure_crypto_provider();
        let pki = common::test_pki::TestPki::new();
        let addr = reserve_dual_stack_addr().await;
        let srv = echo_https_server(&pki, "graceful_https", addr.port());
        let stack = Arc::new(ArcSwap::from_pointee(
            EchoService::new("graceful_https").boxed_clone_sync(),
        ));
        let token = CancellationToken::new();

        let server = tokio::spawn(start_single_server(srv, token.clone(), stack));
        tokio::time::sleep(Duration::from_millis(200)).await;
        token.cancel();

        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("start_single_server must return after cancellation")
            .expect("server task must not panic");

        // Returning means the listeners are gone: the addresses can be re-bound right away.
        TcpListener::bind(addr)
            .await
            .expect("TCP port must be free once start_single_server returned");
        assert_udp_released(addr).await;
    }

    #[test]
    fn test_graceful_shutdown_timeout_configuration_parses_and_defaults() {
        let mut cfg: Config = toml::from_str(
            r#"
            [[Server]]
            name = "default_drain"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Echo"

            [Server.Layers]
            enabled = []

            [[Server]]
            name = "custom_drain"
            ip = "127.0.0.1"
            port = 8081
            protocol = "http"
            service = "Echo"
            graceful_shutdown_timeout_seconds = 3

            [Server.Layers]
            enabled = []
        "#,
        )
        .expect("valid TOML");
        for srv in &mut cfg.servers {
            srv.finalize().unwrap();
        }
        assert_eq!(cfg.servers[0].graceful_shutdown_timeout_seconds, 10);
        assert_eq!(cfg.servers[0].drain_timeout(), Duration::from_secs(10));
        assert_eq!(cfg.servers[1].graceful_shutdown_timeout_seconds, 3);
        assert_eq!(cfg.servers[1].drain_timeout(), Duration::from_secs(3));
    }

    #[tokio::test]
    async fn test_http_server_drains_inflight_request_while_releasing_socket_early() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Empty, Full};
        use hyper_util::rt::TokioIo;
        use tower::Service;

        #[derive(Clone)]
        struct SlowEchoService;

        impl Service<Request<crate::SrvBody>> for SlowEchoService {
            type Response = Response<crate::ServiceRespBody>;
            type Error = SrvError;
            type Future = std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
            >;

            fn poll_ready(
                &mut self,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Result<(), Self::Error>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn call(&mut self, _req: Request<crate::SrvBody>) -> Self::Future {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(
                            Full::new(Bytes::from_static(b"slow-ok"))
                                .map_err(SrvError::from)
                                .boxed(),
                        )
                        .unwrap())
                })
            }
        }

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let mut cfg: Config = toml::from_str(&format!(
            r#"
            [[Server]]
            name = "slow_drain"
            ip = "127.0.0.1"
            port = {}
            protocol = "http"
            service = "Echo"
            graceful_shutdown_timeout_seconds = 3

            [Server.Layers]
            enabled = []
        "#,
            addr.port()
        ))
        .expect("valid TOML");
        cfg.servers[0].finalize().unwrap();
        let srv = Arc::new(cfg.servers.pop().unwrap());
        let stack = Arc::new(ArcSwap::from_pointee(SlowEchoService.boxed_clone_sync()));
        let token = CancellationToken::new();
        let (released_tx, released_rx) = oneshot::channel();

        let server_handle = tokio::spawn(start_single_server_with_socket_signal(
            srv,
            token.clone(),
            stack,
            Some(released_tx),
        ));

        let stream = {
            let mut attempts = 0u32;
            loop {
                match TcpStream::connect(addr).await {
                    Ok(s) => break s,
                    Err(e) if attempts < 50 => {
                        attempts += 1;
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        let _ = e;
                    }
                    Err(e) => panic!("failed to connect to test HTTP server at {addr}: {e}"),
                }
            }
        };

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(hyper::Method::GET)
            .uri("/slow")
            .header("host", addr.to_string())
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp_fut = tokio::spawn(async move { sender.send_request(req).await });

        // Give the server a moment to accept and enter the 300ms handler.
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel();

        // 1. Listening socket is released immediately (before the 300ms request finishes).
        tokio::time::timeout(Duration::from_millis(150), released_rx)
            .await
            .expect("listening socket should be released before slow request finishes")
            .expect("socket release signal must fire");
        let rebound = TcpListener::bind(addr)
            .await
            .expect("port must be re-bindable while old HTTP connections drain");
        drop(rebound);

        // 2. Server task must NOT have returned yet because the in-flight request is still draining.
        assert!(
            !server_handle.is_finished(),
            "server must wait for in-flight request drain before returning"
        );

        // 3. In-flight request completes with 200 OK and body.
        let resp = resp_fut.await.unwrap().expect("in-flight request must succeed");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"slow-ok");

        // 4. Server exits cleanly once drain completes.
        tokio::time::timeout(Duration::from_secs(2), server_handle)
            .await
            .expect("server must exit right after in-flight request completes")
            .expect("server task must not panic");
    }

    #[tokio::test]
    async fn test_run_servers_exits_when_all_listeners_fail_instead_of_idling() {
        ensure_crypto_provider();
        // Occupy a TCP port to force bind failure on the single configured server.
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();

        let toml_cfg = format!(
            r#"
            [[Server]]
            name = "bind_fail_srv"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = {port}
            [Server.Layers]
            enabled = []
        "#
        );
        let mut config: Config = toml::from_str(&toml_cfg).unwrap();
        for s in config.servers.iter_mut() {
            s.finalize().unwrap();
        }
        let token = CancellationToken::new();

        // `run_servers` must exit on its own even though `token` was NOT cancelled.
        tokio::time::timeout(Duration::from_secs(3), run_servers(Arc::new(config), token))
            .await
            .expect("run_servers must not idle when all listeners fail to start");
        drop(occupied);
    }

    #[tokio::test]
    async fn test_start_single_server_reloadable_shuts_down_when_reload_tx_dropped() {
        ensure_crypto_provider();
        let toml_cfg = r#"
            name = "reload_drop_shutdown"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 0
            [Layers]
            enabled = []
        "#;
        let mut srv_cfg: ServerConfig = toml::from_str(toml_cfg).unwrap();
        srv_cfg.finalize().unwrap();
        let srv_cfg = Arc::new(srv_cfg);
        let stack = Arc::new(ArcSwap::from_pointee(build_service_stack(&srv_cfg).unwrap()));
        let cancel_token = CancellationToken::new();
        let (reload_tx, reload_rx) = tokio::sync::watch::channel(ServerReloadUpdate {
            config: srv_cfg.clone(),
            tls_config: None,
        });
        let (released_tx, released_rx) = oneshot::channel();

        let handle = tokio::spawn(start_single_server_reloadable(
            srv_cfg,
            cancel_token.clone(),
            stack,
            Some(released_tx),
            reload_rx,
        ));

        tokio::time::sleep(Duration::from_millis(50)).await;
        // Simulate server.rs shutdown: drop `reload_tx` together with cancelling `cancel_token`.
        drop(reload_tx);
        cancel_token.cancel();

        tokio::time::timeout(Duration::from_secs(2), released_rx)
            .await
            .expect("socket release signal must fire promptly")
            .expect("socket release channel must succeed");
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("start_single_server_reloadable must not deadlock when reload_tx is dropped")
            .expect("server task must not panic");
    }

    #[tokio::test]
    async fn test_execute_health_probe_times_out_on_stalled_response_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        ensure_crypto_provider();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // Upstream immediately returns 200 OK headers with partial body, then stalls indefinitely.
        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = socket.read(&mut req_buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{\"score")
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let root_store = rustls::RootCertStore::empty();
        let tls_config =
            rustls::ClientConfig::builder_with_provider(crate::tls_conf::crypto_provider())
                .with_safe_default_protocol_versions()
                .expect("safe default TLS protocol versions")
                .with_root_certificates(root_store)
                .with_no_client_auth();
        let client = common::client::build_hyper_client(
            tls_config,
            common::client::ClientPoolConfig::default(),
        );
        let req = Request::builder()
            .method(hyper::Method::GET)
            .uri(format!("http://127.0.0.1:{}/health", port))
            .body(http_body_util::Empty::<bytes::Bytes>::new().map_err(|e| match e {}).boxed())
            .unwrap();

        let started = std::time::Instant::now();
        let outcome = execute_health_probe(&client, req, false, Duration::from_millis(120)).await;
        assert_eq!(outcome, HealthProbeResult::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "slowloris health body must abort cleanly at probe timeout"
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn test_execute_health_probe_evaluates_rest_score_and_zero_score() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        ensure_crypto_provider();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            for body in [r#"{"score": 85}"#, r#"{"score": 0}"#] {
                if let Ok((mut socket, _)) = listener.accept().await {
                    let mut req_buf = [0u8; 1024];
                    let _ = socket.read(&mut req_buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            }
        });

        let root_store = rustls::RootCertStore::empty();
        let tls_config =
            rustls::ClientConfig::builder_with_provider(crate::tls_conf::crypto_provider())
                .with_safe_default_protocol_versions()
                .expect("safe default TLS protocol versions")
                .with_root_certificates(root_store)
                .with_no_client_auth();
        let client = common::client::build_hyper_client(
            tls_config,
            common::client::ClientPoolConfig::default(),
        );

        let make_req = || {
            Request::builder()
                .method(hyper::Method::GET)
                .uri(format!("http://127.0.0.1:{}/health", port))
                .body(http_body_util::Empty::<bytes::Bytes>::new().map_err(|e| match e {}).boxed())
                .unwrap()
        };

        assert_eq!(
            execute_health_probe(&client, make_req(), false, Duration::from_secs(2)).await,
            HealthProbeResult::Healthy(85)
        );
        assert_eq!(
            execute_health_probe(&client, make_req(), false, Duration::from_secs(2)).await,
            HealthProbeResult::Unhealthy {
                status: StatusCode::OK,
                health_score_ok: false,
            }
        );
    }

    #[cfg(feature = "cli")]
    #[test]
    fn test_dual_fmt_layers_do_not_duplicate_recorded_traceparent() {
        use std::io;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::{Registry, fmt, layer::SubscriberExt};

        #[derive(Clone, Default)]
        struct SharedWriter(Arc<Mutex<Vec<u8>>>);

        impl SharedWriter {
            fn into_string(self) -> String {
                String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
            }
        }

        impl io::Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl<'a> fmt::MakeWriter<'a> for SharedWriter {
            type Writer = SharedWriter;

            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let stdout_buf = SharedWriter::default();
        let file_buf = SharedWriter::default();

        let stdout_layer = fmt::layer().with_ansi(true).with_writer(stdout_buf.clone());
        let file_layer = fmt::layer()
            .fmt_fields(super::FileFormatFields::default())
            .with_ansi(false)
            .with_writer(file_buf.clone());

        let subscriber = Registry::default().with(stdout_layer).with(file_layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "request",
                http.method = "GET",
                traceparent = tracing::field::Empty
            );
            let _enter = span.enter();
            tracing::Span::current().record(
                "traceparent",
                "00-ac4746a75cdeaa2ef4f0be9bfa7bee9a-03fe4ad60e39c2cb-01",
            );
            tracing::info!("handled request");
        });

        let stdout_out = stdout_buf.into_string();
        let file_out = file_buf.into_string();

        let tp = "00-ac4746a75cdeaa2ef4f0be9bfa7bee9a-03fe4ad60e39c2cb-01";
        assert_eq!(stdout_out.matches(tp).count(), 1, "stdout: {stdout_out}");
        assert_eq!(file_out.matches("traceparent=").count(), 1, "file: {file_out}");
        assert_eq!(file_out.matches(tp).count(), 1, "file: {file_out}");
        assert!(
            !file_out.contains('\x1b'),
            "file log must not contain ANSI escapes: {file_out}"
        );
    }

    #[cfg(feature = "cli")]
    #[test]
    fn test_per_server_log_filter_suppresses_info_when_warn_and_inherits_global() {
        use std::io;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::{
            EnvFilter, Layer as _, Registry, filter::FilterExt as _, fmt,
            layer::SubscriberExt as _,
        };

        #[derive(Clone, Default)]
        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl SharedWriter {
            fn into_string(self) -> String {
                String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
            }
        }
        impl io::Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> fmt::MakeWriter<'a> for SharedWriter {
            type Writer = SharedWriter;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        // Configure unique test servers directly via Config::finalize + ServerMetrics.
        let mut warn_srv = ServerConfig {
            name: "nc_span_warn_filter_test".to_string(),
            enabled: true,
            protocol: Protocol::Http,
            service: ServiceType::Echo,
            log_level: Some(crate::configuration::LogLevel::Warn),
            ip: Some("127.0.0.1".to_string()),
            port: Some(8080),
            ..ServerConfig::default()
        };
        warn_srv.finalize().unwrap();
        // Ensure override is active even if another global config existed in this test binary.
        warn_srv
            .metrics
            .set_server_log_level(Some(crate::configuration::LogLevel::Warn));

        let mut inherit_srv = ServerConfig {
            name: "other_inherit_filter_test".to_string(),
            enabled: true,
            protocol: Protocol::Http,
            service: ServiceType::Echo,
            log_level: None,
            ip: Some("127.0.0.1".to_string()),
            port: Some(8081),
            ..ServerConfig::default()
        };
        inherit_srv.finalize().unwrap();
        inherit_srv.metrics.set_server_log_level(None);

        let buf = SharedWriter::default();
        let filter = EnvFilter::new("info").and(super::PerServerLogFilter);
        let layer = fmt::layer()
            .with_ansi(false)
            .with_writer(buf.clone())
            .with_filter(filter);
        let subscriber = Registry::default().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let warn_span = tracing::info_span!("request", server = %"nc_span_warn_filter_test");
            {
                let _enter = warn_span.enter();
                tracing::info!(target: "praeco::tls", role = "client", "outbound tls info should be suppressed");
                tracing::warn!(target: "praeco::tls", role = "client", "outbound tls warn should appear");
            }
            // Event carrying `server` field directly outside any span.
            tracing::info!(target: "praeco::tls", server = %"nc_span_warn_filter_test", "top-level tls info suppressed");
            tracing::warn!(target: "praeco::tls", server = %"nc_span_warn_filter_test", "top-level tls warn allowed");

            let inherit_span = tracing::info_span!("request", server = %"other_inherit_filter_test");
            {
                let _enter = inherit_span.enter();
                tracing::info!(target: "praeco::tls", role = "client", "inherited info should appear");
            }
        });

        let out = buf.into_string();
        assert!(!out.contains("outbound tls info should be suppressed"), "out: {out}");
        assert!(out.contains("outbound tls warn should appear"), "out: {out}");
        assert!(!out.contains("top-level tls info suppressed"), "out: {out}");
        assert!(out.contains("top-level tls warn allowed"), "out: {out}");
        assert!(out.contains("inherited info should appear"), "out: {out}");
    }

    #[cfg(feature = "cli")]
    #[test]
    fn test_log_stdout_disabled_supports_file_only_and_silent_nosubscriber() {
        use std::io;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::{EnvFilter, Layer as _, Registry, fmt, layer::SubscriberExt as _};

        #[derive(Clone, Default)]
        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl SharedWriter {
            fn into_string(self) -> String {
                String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
            }
        }
        impl io::Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> fmt::MakeWriter<'a> for SharedWriter {
            type Writer = SharedWriter;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        // 1. File-only mode (`log_stdout = false`, `log_dir = Some(...)`):
        let stdout_buf = SharedWriter::default();
        let file_buf = SharedWriter::default();
        let log_stdout = false;

        let stdout_layer = log_stdout.then(|| {
            fmt::layer()
                .with_ansi(true)
                .with_writer(stdout_buf.clone())
                .with_filter(EnvFilter::new("info"))
        });
        let file_layer = Some(
            fmt::layer()
                .fmt_fields(super::FileFormatFields::default())
                .with_ansi(false)
                .with_writer(file_buf.clone())
                .with_filter(EnvFilter::new("info")),
        );

        let subscriber = Registry::default().with(stdout_layer).with(file_layer);
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("request", server = "file_only_srv");
            let _enter = span.enter();
            tracing::info!("file-only event");
        });

        assert!(
            stdout_buf.into_string().is_empty(),
            "stdout must stay empty when log_stdout = false"
        );
        let file_out = file_buf.into_string();
        assert!(file_out.contains("file-only event"), "file: {file_out}");
        assert!(
            !file_out.contains('\x1b'),
            "file log must not contain ANSI escapes: {file_out}"
        );

        // 2. Completely silent mode (`log_stdout = false`, `log_dir = None`, OTLP off):
        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            let span = tracing::info_span!("silent_span");
            assert!(
                span.is_disabled(),
                "NoSubscriber must disable spans with zero slab allocations"
            );
            assert!(!tracing::enabled!(tracing::Level::ERROR));
        });
    }

    #[cfg(feature = "http3")]
    #[tokio::test]
    async fn h3_conn_state_handle_ref_and_panic_safe_stream_guard_drain() {
        use crate::BoxCloneSyncService;
        use bytes::Bytes;

        let echo_svc: BoxedCloneService =
            BoxCloneSyncService::new(tower::service_fn(|req: Request<crate::SrvBody>| async move {
                let roles = req
                    .extensions()
                    .get::<Arc<crate::configuration::RoleVec<6>>>()
                    .map(|r| {
                        r.iter()
                            .map(|u| u.0.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                let body: crate::ServiceRespBody = http_body_util::Full::new(Bytes::from(roles))
                    .map_err(SrvError::from)
                    .boxed();
                Ok(Response::new(body))
            }));

        let dynamic_stack = Arc::new(ArcSwap::from_pointee(echo_svc));
        let mut initial_oids = HashMap::new();
        initial_oids.insert("1.2.3.4".to_string(), UserRole("Viewer".into()));
        let live_oids = Arc::new(ArcSwap::from_pointee(initial_oids));

        let conn_state = Arc::new(super::H3ConnState {
            handler: ConnectionHandler::with_dynamic_stack_and_oids(
                dynamic_stack,
                "127.0.0.1:4433".parse().unwrap(),
                vec!["1.2.3.4".to_string()],
                None,
                Some("bench.local".to_string()),
                Arc::clone(&live_oids),
            )
            .with_expected_sni(Some(Arc::from("bench.local"))),
            semaphore: tokio::sync::Semaphore::new(super::MAX_CONCURRENT_H3_STREAMS as usize),
        });

        // 1. Normal stream request via shared `handle_ref` + `H3StreamGuard`
        conn_state.semaphore.try_acquire().unwrap().forget();
        let guard = super::H3StreamGuard {
            state: Arc::clone(&conn_state),
        };
        let empty_body: crate::SrvBody = http_body_util::Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed();
        let req = Request::builder()
            .uri("https://bench.local/echo")
            .body(empty_body)
            .unwrap();
        let resp = guard.state.handler.handle_ref(req).await.unwrap();
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body_bytes[..], b"Viewer");
        drop(guard);

        // 2. SIGHUP reload of `live_oid_mapping` updates resolved role through shared `&self`
        let mut updated_oids = HashMap::new();
        updated_oids.insert("1.2.3.4".to_string(), UserRole("Admin".into()));
        live_oids.store(Arc::new(updated_oids));

        let empty_body2: crate::SrvBody = http_body_util::Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed();
        let req2 = Request::builder()
            .uri("https://bench.local/echo")
            .body(empty_body2)
            .unwrap();
        let resp2 = conn_state.handler.handle_ref(req2).await.unwrap();
        let body_bytes2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body_bytes2[..], b"Admin");

        // 3. Even if a spawned stream task panics, `H3StreamGuard::drop` restores its permit
        // so graceful drain (`acquire_many(MAX_CONCURRENT_H3_STREAMS)`) never deadlocks.
        conn_state.semaphore.try_acquire().unwrap().forget();
        let panic_guard = super::H3StreamGuard {
            state: Arc::clone(&conn_state),
        };
        let jh = tokio::spawn(async move {
            let _g = panic_guard;
            panic!("simulated stream panic");
        });
        assert!(jh.await.unwrap_err().is_panic());

        let drained = tokio::time::timeout(
            Duration::from_secs(1),
            conn_state
                .semaphore
                .acquire_many(super::MAX_CONCURRENT_H3_STREAMS),
        )
        .await;
        assert!(drained.is_ok(), "all stream permits must be restored");
    }
}
