#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! # Praeco Relay Server Binary
//!
//! Entry point for the Zero-Trust, SNI-based TCP Relay Server.
//!
//! Loads [`RelayConfig`], initializes observability (OpenTelemetry + non-blocking rolling file logs),
//! binds the Control Plane and Data Plane TCP listeners, and manages graceful shutdown.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anyhow::{Context, Result};
use praeco_cli_runtime::{
    TracingBootstrapConfig, TracingGuards, init_tracing, wait_for_shutdown_signal,
};
use praeco_relay_server::{
    ControlPlaneOptions, RelayConfig, RelayConnectionTracker, SessionMap, new_session_map,
    run_control_plane_with_options, run_data_plane_with_stream_timeout,
    setup_mtls_acceptor_and_crl_watcher,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

/// Configures tracing, daily rolling file logging (if `log_dir` is configured),
/// and OpenTelemetry (OTLP) via [`praeco_cli_runtime::init_tracing`].
fn setup_tracing(config: &RelayConfig) -> Result<TracingGuards> {
    let bootstrap = TracingBootstrapConfig::new("praeco-relay", "relay")
        .with_log_dir(config.log_dir.as_deref())
        .with_log_stdout(config.log_stdout_enabled())
        .with_otlp(
            config.enable_opentelemetry.unwrap_or(false),
            config
                .jaeger_endpoint
                .as_deref()
                .unwrap_or("http://localhost:4317"),
            config.otel_log_level.as_deref().unwrap_or("info"),
            config.otel_sample_ratio.unwrap_or(1.0),
        );

    init_tracing(&bootstrap).map_err(anyhow::Error::from)
}

/// Resolves the Relay Server configuration file path from process CLI arguments,
/// `RELAY_CONFIG`/`CONFIG_DIR` environment variables, working directory, or
/// `/etc/praeco/RelayConfig.toml` via [`common::config_path::resolve_config_path`].
fn resolve_relay_config_path() -> Result<String> {
    common::config_path::resolve_config_path(&common::config_path::ConfigPathSpec {
        specific_env_var: "RELAY_CONFIG",
        config_dir_subdir: "relay",
        default_filename: "RelayConfig.toml",
        local_candidates: &["RelayConfig.toml", "relay-server/RelayConfig.toml"],
        system_fallback: std::path::Path::new("/etc/praeco/RelayConfig.toml"),
    })
    .map_err(anyhow::Error::from)
}

/// Entry point for the Relay Server.
///
/// Loads the configuration, sets up observability, initializes the mTLS acceptor,
/// and spawns the Data Plane (HTTPS traffic) and Control Plane (internal mTLS registration).
#[tokio::main]
async fn main() -> Result<()> {
    let config_path = resolve_relay_config_path()?;
    let config = RelayConfig::load(&config_path)?;
    let tracing_guards = setup_tracing(&config)?;

    info!("Configuration loaded from: {}", config_path);

    // Install default crypto provider for rustls
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    info!("Starting Praeco Relay Server...");

    let active_tunnels: SessionMap = new_session_map();
    let cancel_token = CancellationToken::new();

    let strict_crl = config.strict_crl.unwrap_or(true);
    let crl_reload_interval =
        Duration::from_secs(config.crl_reload_interval_secs.unwrap_or(60));
    let (tls_acceptor, reload_rx) = setup_mtls_acceptor_and_crl_watcher(
        config.ca_cert_path.clone(),
        config.server_cert_path.clone(),
        config.server_key_path.clone(),
        config.crl_path.clone(),
        crl_reload_interval,
        cancel_token.clone(),
        strict_crl,
    )
    .context("Failed to setup mTLS acceptor and CRL reload watcher")?;

    // --- Bind & Spawn Control Plane ---
    let control_listener = TcpListener::bind(&config.control_plane_addr)
        .await
        .with_context(|| {
            format!(
                "Failed to bind control plane on {}",
                config.control_plane_addr
            )
        })?;
    let control_tunnels = active_tunnels.clone();
    let control_handshake_timeout =
        Duration::from_secs(config.control_plane_handshake_timeout_secs.unwrap_or(10));
    let max_yamux_streams = config.max_yamux_streams.unwrap_or(4096);
    let enable_proxy_protocol = config.enable_proxy_protocol.unwrap_or(true);
    let control_cancel = cancel_token.clone();
    let control_max_global = config
        .control_plane_max_concurrent_connections
        .unwrap_or(praeco_relay_server::DEFAULT_CONTROL_MAX_CONNECTIONS);
    let control_max_per_ip = config
        .control_plane_max_concurrent_connections_per_ip
        .unwrap_or(praeco_relay_server::DEFAULT_CONTROL_MAX_CONNECTIONS_PER_IP);
    let control_tracker = Arc::new(RelayConnectionTracker::new(
        control_max_global,
        control_max_per_ip,
    ));
    let control_options = ControlPlaneOptions {
        connection_tracker: control_tracker,
        reload_rx: Some(reload_rx),
        liveness_probe_timeout: Duration::from_millis(
            config
                .same_cert_takeover_probe_timeout_ms
                .unwrap_or(praeco_relay_server::DEFAULT_SAME_CERT_TAKEOVER_PROBE_TIMEOUT_MS)
                .max(1),
        ),
    };

    let mut control_handle = tokio::spawn(async move {
        if let Err(e) = run_control_plane_with_options(
            control_listener,
            tls_acceptor,
            control_tunnels,
            control_handshake_timeout,
            max_yamux_streams,
            enable_proxy_protocol,
            control_cancel,
            control_options,
        )
        .await
        {
            error!("Control plane failed: {}", e);
        }
    });

    // --- Bind & Spawn Data Plane ---
    let data_listener = TcpListener::bind(&config.data_plane_addr)
        .await
        .with_context(|| format!("Failed to bind data plane on {}", config.data_plane_addr))?;
    let rate_rate = config.rate_limit_connections_per_sec.unwrap_or(50) as f32;
    let rate_burst = config.rate_limit_burst.unwrap_or(100) as f32;
    let idle_timeout = match config.data_plane_idle_timeout_secs.unwrap_or(1800) {
        0 => None,
        secs => Some(Duration::from_secs(secs)),
    };
    let tcp_keepalive = match config.tcp_keepalive_secs.unwrap_or(60) {
        0 => None,
        secs => Some(Duration::from_secs(secs)),
    };
    let max_global_conn = config.max_concurrent_connections.unwrap_or(10000);
    let max_ip_conn = config.max_concurrent_connections_per_ip.unwrap_or(100);
    let connection_tracker = Arc::new(RelayConnectionTracker::new(max_global_conn, max_ip_conn));
    let client_hello_timeout = Duration::from_secs(config.client_hello_timeout_secs.unwrap_or(10));
    let tunnel_stream_open_timeout =
        Duration::from_secs(config.tunnel_stream_open_timeout_secs.unwrap_or(5).max(1));
    let data_cancel = cancel_token.clone();

    let mut data_handle = tokio::spawn(async move {
        if let Err(e) = run_data_plane_with_stream_timeout(
            data_listener,
            active_tunnels,
            rate_rate,
            rate_burst,
            idle_timeout,
            tcp_keepalive,
            connection_tracker,
            client_hello_timeout,
            tunnel_stream_open_timeout,
            data_cancel,
        )
        .await
        {
            error!("Data plane failed: {}", e);
        }
    });

    tokio::select! {
        res = wait_for_shutdown_signal("Relay Server") => {
            res?;
            cancel_token.cancel();
            let _ = tokio::join!(control_handle, data_handle);
        }
        res = &mut control_handle => {
            error!("Control plane exited unexpectedly ({:?}); shutting down Relay Server", res);
            cancel_token.cancel();
            if let Err(e) = data_handle.await {
                error!("Data plane task panicked during shutdown: {:?}", e);
            }
        }
        res = &mut data_handle => {
            error!("Data plane exited unexpectedly ({:?}); shutting down Relay Server", res);
            cancel_token.cancel();
            if let Err(e) = control_handle.await {
                error!("Control plane task panicked during shutdown: {:?}", e);
            }
        }
    }

    tracing_guards.shutdown();
    Ok(())
}
