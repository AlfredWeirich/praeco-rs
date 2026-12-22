#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! # High-Performance mTLS / HTTP/2 / HTTP/3 Load & Diagnostic Client
//!
//! A multi-connection, zero-allocation hot-path HTTP(S) and HTTP/3 (QUIC) client
//! designed for both **functional zero-trust testing** (mTLS, custom OIDs, JWT)
//! and **high-throughput load generation** against `praeco-rs`.
//!
//! ## Architecture Overview
//!
//! - **Multi-Connection Worker Sharding (`--connections`, `--streams`):**
//!   Spawns `C` independent Tokio worker tasks, each owning its own dedicated
//!   TCP/TLS HTTP/2 connection (`hyper::client::conn::http2::SendRequest`) or
//!   QUIC/HTTP/3 connection (`quinn` + `h3`) and driving `S` persistent stream
//!   loops in-place without per-request `FuturesUnordered` node allocations or
//!   shared connection-pool mutex contention.
//! - **Zero-Allocation Hot Path:**
//!   Pre-parses the HTTP `Method`, `Uri`, `HeaderMap` (`Authorization`, `Content-Type`),
//!   and `Bytes` request body once before starting the clock, and drains response
//!   body frames zero-copy without heap-copying or UTF-8-decoding payloads unless
//!   `TRACE` logging is enabled or a non-2xx error occurs.
//! - **Count-Based (`-i`) & Time-Boxed (`-d`) Modes with Latency Percentiles:**
//!   Supports both exact request counts (`-i 100000`) and duration runs (`-d 5s`),
//!   collecting lock-free per-stream latency samples (`avg`, `p50`, `p95`, `p99`).

use std::error::Error as StdError;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use anyhow::{Context, Error};
use bytes::{Buf, Bytes};
use clap::{Parser, ValueEnum};
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Method, Request,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
    http::uri::Uri,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
};
use tokio::net::{TcpStream, lookup_host};
use tokio::task::JoinSet;
use tracing::{error, trace};

/// Use `mimalloc` to minimize multi-threaded allocator contention under high RPS.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Maximum latency samples retained across all workers (~8 MiB of `u32`s) so long
/// time-boxed runs remain bounded in memory while request/byte counters stay exact.
const MAX_TOTAL_LATENCY_SAMPLES: usize = 2_000_000;

/// HTTP/2 initial per-stream receive window (1 MiB) to avoid frequent `WINDOW_UPDATE` stalls.
const H2_INITIAL_STREAM_WINDOW: u32 = 1024 * 1024;

/// HTTP/2 initial connection-wide receive window (4 MiB).
const H2_INITIAL_CONN_WINDOW: u32 = 4 * 1024 * 1024;

// =============================================================================
// Entrypoint
// =============================================================================

/// Program entrypoint.
#[tokio::main]
async fn main() -> Result<(), Error> {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(env_filter).init();

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("Failed to install rustls crypto provider"))?;

    let cli = Cli::parse();
    validate_cli(&cli)?;

    let plan = plan_workload(&cli)?;
    let prepared = Arc::new(PreparedRequest::from_cli(&cli)?);

    match cli.http_version {
        HttpVersion::H2 => run_h2(&cli, &plan, prepared).await,
        HttpVersion::H3 => run_h3(&cli, &plan, prepared).await,
    }
}

// =============================================================================
// CLI Definitions
// =============================================================================

/// Command-line arguments for configuring `praeco-client`.
#[derive(Parser, Debug)]
#[clap(author, version, about)]
struct Cli {
    /// Total number of requests to send (ignored when `--duration` is set).
    #[clap(short = 'i', long, default_value_t = 10)]
    num_req: u32,

    /// Total maximum number of requests in flight across connections
    /// (overridden when `--streams` is specified explicitly).
    #[clap(long, default_value_t = 128, value_parser = clap::value_parser!(u16).range(1..))]
    num_parallel: u16,

    /// Number of independent TCP/TLS (HTTP/2) or QUIC (HTTP/3) connections.
    /// Defaults to 1 for small diagnostic runs (`-i < 1024`) and auto-scales to
    /// logical CPU cores for high-volume (`-i >= 1024`) or `--duration` benchmarks.
    #[clap(long, visible_alias = "conns", value_parser = clap::value_parser!(u16).range(1..))]
    connections: Option<u16>,

    /// Number of concurrent multiplexed streams per connection (like `oha -p` / `h2load -m`).
    /// When set, total in-flight concurrency equals `connections * streams`.
    #[clap(long, visible_alias = "streams-per-conn", value_parser = clap::value_parser!(u16).range(1..))]
    streams: Option<u16>,

    /// Optional benchmark duration (e.g. `5s`, `500ms`, `1m`); overrides `-i / --num-req`.
    #[clap(short = 'd', long, value_name = "DURATION")]
    duration: Option<String>,

    /// Skip the pre-benchmark warm-up request in `--duration` mode.
    #[clap(long, default_value_t = false)]
    no_warmup: bool,

    /// Authentication / security mode (determines TLS and auth setup).
    #[clap(short = 's', long, value_enum, default_value_t = Protocol::Https)]
    security: Protocol,

    /// HTTP version to use: `h2` (TCP + optional TLS, default) or `h3` (QUIC / UDP).
    #[clap(short = 'v', long = "http-version", value_enum, default_value_t = HttpVersion::H2)]
    http_version: HttpVersion,

    /// Path to the root CA certificate (PEM) used to verify the server's identity.
    #[clap(short = 'r', long, value_name = "Root ca")]
    ca: Option<String>,

    /// Path to a file containing a JWT token (for `-s jwt` mode).
    #[clap(long, short = 'j', value_name = "jwt file")]
    jwt: Option<String>,

    /// Path to the client certificate (PEM) for mTLS authentication.
    #[clap(short = 'c', long, value_name = "client cert")]
    cert: Option<String>,

    /// Path to the client private key (PEM) for mTLS authentication.
    #[clap(short = 'k', long, value_name = "client-key")]
    key: Option<String>,

    /// HTTP request method (`GET`, `POST`, `PUT`, `DELETE`, …).
    #[clap(
        short = 'm',
        long,
        default_value = "GET",
        value_name = "request method"
    )]
    method: String,

    /// Optional request body payload (defaults to `"Hello, World!"` for `POST`/`PUT`/`PATCH`).
    #[clap(long, value_name = "BODY")]
    body: Option<String>,

    /// Optional `Content-Type` header sent with requests carrying a body.
    #[clap(long, value_name = "MIME")]
    content_type: Option<String>,

    /// Server address in `host:port` format (e.g. `127.0.0.1:1337`).
    #[clap(short = 'u', long, default_value = "127.0.0.1:1337")]
    uri: String,

    /// Request path appended to the URI (e.g. `/`, `/api/health`).
    #[clap(long, short = 'p', default_value = "/", value_name = "request path")]
    path: String,
}

/// Selects the HTTP protocol version (and underlying transport).
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum HttpVersion {
    /// HTTP/2 over TCP (+ TLS or plaintext `h2c` prior knowledge).
    H2,
    /// HTTP/3 over QUIC (UDP).
    H3,
}

/// Authentication / security protocols supported by the client.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Protocol {
    Http,
    Https,
    Jwt,
    Mtls,
}

// =============================================================================
// Workload Planning & Pre-Built Request Template
// =============================================================================

/// Execution mode: either a fixed total request count or a wall-clock duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunMode {
    Count(usize),
    Duration(Duration),
}

/// Pre-computed connection and stream distribution across worker tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkloadPlan {
    mode: RunMode,
    connections: usize,
    streams_per_worker: Vec<usize>,
    quotas_per_worker: Vec<usize>,
    total_concurrency: usize,
    sample_cap_per_stream: usize,
}

/// Pre-parsed, zero-allocation request template shared across all workers.
#[derive(Debug)]
struct PreparedRequest {
    uri: Uri,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
    has_body: bool,
    trace_body: bool,
}

impl PreparedRequest {
    /// Builds a reusable [`PreparedRequest`] once before launching worker tasks.
    fn from_cli(cli: &Cli) -> Result<Self, Error> {
        let uri = build_uri(cli)?;
        let method_upper = cli.method.trim().to_ascii_uppercase();
        let method = Method::from_bytes(method_upper.as_bytes())
            .with_context(|| format!("Invalid HTTP method '{}'", cli.method))?;

        let mut headers = HeaderMap::new();
        if let Some(token) = read_jwt(cli)? {
            let auth_val = HeaderValue::from_str(&format!("Bearer {token}"))
                .context("JWT token contains invalid HTTP header bytes")?;
            headers.insert(AUTHORIZATION, auth_val);
        }
        if let Some(ref ct) = cli.content_type {
            let ct_val = HeaderValue::from_str(ct)
                .with_context(|| format!("Invalid Content-Type header '{ct}'"))?;
            headers.insert(CONTENT_TYPE, ct_val);
        }

        let default_method_has_body = matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH
        );
        let (body, has_body) = match &cli.body {
            Some(custom) => (Bytes::from(custom.clone()), true),
            None if default_method_has_body => (Bytes::from_static(b"Hello, World!"), true),
            None => (Bytes::new(), false),
        };

        Ok(Self {
            uri,
            method,
            headers,
            body,
            has_body,
            trace_body: tracing::enabled!(tracing::Level::TRACE),
        })
    }

    /// Constructs a fresh `hyper::Request<Full<Bytes>>` using cheap refcount clones
    /// (zero heap allocations when `headers` is empty).
    #[inline]
    fn make_hyper_request(&self) -> Request<Full<Bytes>> {
        let payload = if self.has_body {
            Full::new(self.body.clone())
        } else {
            Full::new(Bytes::new())
        };
        let mut req = Request::new(payload);
        *req.method_mut() = self.method.clone();
        *req.uri_mut() = self.uri.clone();
        if !self.headers.is_empty() {
            *req.headers_mut() = self.headers.clone();
        }
        req
    }

    /// Constructs a fresh `hyper::Request<()>` for `h3` stream headers.
    #[inline]
    fn make_h3_request(&self) -> Request<()> {
        let mut req = Request::new(());
        *req.method_mut() = self.method.clone();
        *req.uri_mut() = self.uri.clone();
        if !self.headers.is_empty() {
            *req.headers_mut() = self.headers.clone();
        }
        req
    }
}

/// Parses human-friendly duration strings (`"5s"`, `"500ms"`, `"1m"`, or `"5"` seconds).
fn parse_duration(raw: &str) -> Result<Duration, Error> {
    let s = raw.trim();
    if s.is_empty() {
        anyhow::bail!("Duration must not be empty");
    }
    let dur = if let Some(ms) = s.strip_suffix("ms") {
        let v: u64 = ms
            .trim()
            .parse()
            .with_context(|| format!("Invalid millisecond duration '{raw}'"))?;
        Duration::from_millis(v)
    } else if let Some(sec) = s.strip_suffix('s') {
        let v: u64 = sec
            .trim()
            .parse()
            .with_context(|| format!("Invalid second duration '{raw}'"))?;
        Duration::from_secs(v)
    } else if let Some(min) = s.strip_suffix('m') {
        let v: u64 = min
            .trim()
            .parse()
            .with_context(|| format!("Invalid minute duration '{raw}'"))?;
        Duration::from_secs(v.saturating_mul(60))
    } else {
        let v: u64 = s
            .parse()
            .with_context(|| format!("Invalid duration '{raw}' (expected e.g. '5s', '500ms', '1m')"))?;
        Duration::from_secs(v)
    };

    if dur.is_zero() {
        anyhow::bail!("Duration must be greater than 0");
    }
    Ok(dur)
}

/// Computes the worker/connection count, per-worker stream concurrency, and per-worker quotas.
fn plan_workload(cli: &Cli) -> Result<WorkloadPlan, Error> {
    let default_cores = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 64))
        .unwrap_or(8);

    let mode = match cli.duration.as_deref() {
        Some(raw) => RunMode::Duration(parse_duration(raw)?),
        None => RunMode::Count(cli.num_req as usize),
    };

    if let RunMode::Count(0) = mode {
        return Ok(WorkloadPlan {
            mode,
            connections: 0,
            streams_per_worker: Vec::new(),
            quotas_per_worker: Vec::new(),
            total_concurrency: 0,
            sample_cap_per_stream: 0,
        });
    }

    let mut connections = match cli.connections {
        Some(c) => c as usize,
        None => {
            if cli.streams.is_some() {
                default_cores
            } else {
                match mode {
                    RunMode::Duration(_) => default_cores.min(cli.num_parallel as usize),
                    RunMode::Count(total) if total >= 1024 => {
                        default_cores.min(cli.num_parallel as usize)
                    }
                    RunMode::Count(_) => 1,
                }
            }
        }
    };

    if let RunMode::Count(total) = mode {
        connections = connections.min(total).max(1);
    }

    let streams_per_worker: Vec<usize> = match cli.streams {
        Some(s) => vec![s as usize; connections],
        None => {
            let target_parallel = (cli.num_parallel as usize).max(connections);
            let base = target_parallel / connections;
            let rem = target_parallel % connections;
            (0..connections)
                .map(|idx| base + usize::from(idx < rem))
                .collect()
        }
    };

    let quotas_per_worker: Vec<usize> = match mode {
        RunMode::Count(total) => {
            let base = total / connections;
            let rem = total % connections;
            (0..connections)
                .map(|idx| base + usize::from(idx < rem))
                .collect()
        }
        RunMode::Duration(_) => vec![0; connections],
    };

    let total_concurrency: usize = streams_per_worker.iter().sum();
    let sample_cap_per_stream = (MAX_TOTAL_LATENCY_SAMPLES / total_concurrency.max(1)).max(16);

    Ok(WorkloadPlan {
        mode,
        connections,
        streams_per_worker,
        quotas_per_worker,
        total_concurrency,
        sample_cap_per_stream,
    })
}

/// Validates that all required CLI arguments are present for the chosen [`Protocol`].
fn validate_cli(cli: &Cli) -> Result<(), Error> {
    if cli.http_version == HttpVersion::H3 && cli.security == Protocol::Http {
        anyhow::bail!("HTTP/3 (-v h3) requires TLS; use -s https, -s jwt, or -s mtls");
    }
    match cli.security {
        Protocol::Https | Protocol::Http => {}
        Protocol::Jwt => {
            if cli.jwt.is_none() {
                anyhow::bail!("--jwt <jwt file> must be set for JWT");
            }
        }
        Protocol::Mtls => {
            if cli.cert.is_none() || cli.key.is_none() {
                anyhow::bail!("--cert <client cert> and --key <client-key> must be set for mTLS");
            }
        }
    }
    Ok(())
}

// =============================================================================
// Per-Stream & Aggregated Benchmark Statistics
// =============================================================================

/// Lock-free statistics accumulated locally by a single persistent stream loop.
#[derive(Default)]
struct StreamStats {
    completed: usize,
    failed: usize,
    bytes_read: u64,
    total_latency_ns: u128,
    latencies_us: Vec<u32>,
}

impl StreamStats {
    fn with_sample_capacity(cap: usize) -> Self {
        Self {
            latencies_us: Vec::with_capacity(cap.min(4096)),
            ..Self::default()
        }
    }

    #[inline]
    fn record_ok(&mut self, elapsed: Duration, bytes: usize, sample_cap: usize) {
        self.completed += 1;
        self.bytes_read += bytes as u64;
        let nanos = elapsed.as_nanos();
        self.total_latency_ns += nanos;
        if self.latencies_us.len() < sample_cap {
            let us = (nanos / 1_000).min(u128::from(u32::MAX)) as u32;
            self.latencies_us.push(us);
        }
    }

    #[inline]
    fn record_err(&mut self) {
        self.completed += 1;
        self.failed += 1;
    }

    fn merge(&mut self, mut other: StreamStats) {
        self.completed += other.completed;
        self.failed += other.failed;
        self.bytes_read += other.bytes_read;
        self.total_latency_ns += other.total_latency_ns;
        self.latencies_us.append(&mut other.latencies_us);
    }
}

// =============================================================================
// HTTP/2 (Direct Per-Connection SendRequest + HTTP/1.1 ALPN Fallback)
// =============================================================================

/// Transport handle owned exclusively by a single HTTP/2 worker task.
#[derive(Clone)]
enum H2WorkerTransport {
    /// Direct `hyper` HTTP/2 connection handle (zero pool mutex overhead).
    DirectH2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
    /// Fallback pooled client when a TLS peer negotiates `http/1.1` via ALPN.
    Http1Pool(Arc<Client<common::client::HttpsConnector<HttpConnector>, Full<Bytes>>>),
}

/// Runs the multi-connection **HTTP/2** (or `h2c` / ALPN `http/1.1` fallback) workload.
async fn run_h2(
    cli: &Cli,
    plan: &WorkloadPlan,
    prepared: Arc<PreparedRequest>,
) -> Result<(), Error> {
    if plan.connections == 0 {
        print_stats(Instant::now(), &StreamStats::default(), 0, 0);
        return Ok(());
    }

    let server_addr = resolve_target_addr(&cli.uri).await?;
    let server_name = extract_server_name(&cli.uri).to_string();

    let tls_connector = if cli.security == Protocol::Http {
        None
    } else {
        let root_store = common::build_root_store(cli.ca.as_deref().map(std::path::Path::new))?;
        let mut tls_cfg = match cli.security {
            Protocol::Https | Protocol::Jwt | Protocol::Http => {
                common::build_tls_client_config(root_store, None, None)?
            }
            Protocol::Mtls => common::build_tls_client_config(
                root_store,
                cli.cert.as_deref().map(std::path::Path::new),
                cli.key.as_deref().map(std::path::Path::new),
            )?,
        };
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Some(tokio_rustls::TlsConnector::from(Arc::new(tls_cfg)))
    };

    let do_warmup = matches!(plan.mode, RunMode::Duration(_)) && !cli.no_warmup;

    // Phase 1: Establish all connections (and optional warm-up) concurrently.
    // Using `try_join_all` guarantees fail-fast error propagation without any barrier deadlock.
    let connect_futs = (0..plan.connections).map(|_| {
        let prepared = Arc::clone(&prepared);
        let tls_connector = tls_connector.clone();
        let server_name = server_name.clone();
        let uri_authority = cli.uri.clone();
        let fallback_ca = cli.ca.clone();
        let fallback_cert = cli.cert.clone();
        let fallback_key = cli.key.clone();
        let security = cli.security;
        async move {
            let transport = connect_h2_worker(
                server_addr,
                &server_name,
                &uri_authority,
                tls_connector,
                security,
                &fallback_ca,
                fallback_cert.as_deref(),
                fallback_key.as_deref(),
            )
            .await?;

            if do_warmup {
                let _ = do_request_h2(&transport, &prepared).await?;
            }
            Ok::<_, Error>(transport)
        }
    });
    let transports = futures::future::try_join_all(connect_futs).await?;

    // Phase 2: Start benchmark clock and spawn one worker task per established connection.
    let start = Instant::now();
    let deadline = match plan.mode {
        RunMode::Duration(d) => Some(start + d),
        RunMode::Count(_) => None,
    };
    let mut workers: JoinSet<StreamStats> = JoinSet::new();

    for (idx, transport) in transports.into_iter().enumerate() {
        let streams = plan.streams_per_worker[idx];
        let quota = plan.quotas_per_worker[idx];
        let sample_cap = plan.sample_cap_per_stream;
        let prepared = Arc::clone(&prepared);

        workers.spawn(async move {
            let remaining = AtomicUsize::new(quota);

            let stream_futs = (0..streams).map(|_| {
                let transport = transport.clone();
                let prepared = Arc::clone(&prepared);
                let remaining_ref = &remaining;
                async move {
                    let mut stats = StreamStats::with_sample_capacity(sample_cap);
                    loop {
                        if let Some(dl) = deadline {
                            if Instant::now() >= dl {
                                break;
                            }
                        } else if !claim_quota(remaining_ref) {
                            break;
                        }

                        let req_start = Instant::now();
                        match do_request_h2(&transport, &prepared).await {
                            Ok(bytes) => stats.record_ok(req_start.elapsed(), bytes, sample_cap),
                            Err(e) => {
                                stats.record_err();
                                error!("Request failed: {e}");
                            }
                        }
                    }
                    stats
                }
            });

            let mut stream_set: FuturesUnordered<_> = stream_futs.collect();
            let mut worker_stats = StreamStats::default();
            while let Some(s) = stream_set.next().await {
                worker_stats.merge(s);
            }
            worker_stats
        });
    }

    let mut total_stats = StreamStats::default();
    while let Some(joined) = workers.join_next().await {
        let worker_stats = joined.context("HTTP/2 worker task panicked")?;
        total_stats.merge(worker_stats);
    }

    print_stats(start, &total_stats, plan.total_concurrency, plan.connections);

    if total_stats.failed > 0 {
        return Err(anyhow::anyhow!(
            "{} of {} H2 requests failed",
            total_stats.failed,
            total_stats.completed
        ));
    }
    Ok(())
}

/// Establishes a dedicated TCP (+ optional TLS) connection and performs an HTTP/2 handshake.
#[allow(clippy::too_many_arguments)]
async fn connect_h2_worker(
    server_addr: SocketAddr,
    server_name: &str,
    uri_authority: &str,
    tls_connector: Option<tokio_rustls::TlsConnector>,
    security: Protocol,
    ca: &Option<String>,
    cert: Option<&str>,
    key: Option<&str>,
) -> Result<H2WorkerTransport, Error> {
    let tcp = TcpStream::connect(server_addr)
        .await
        .with_context(|| format!("Failed to connect TCP to {server_addr}"))?;
    let _ = tcp.set_nodelay(true);

    if let Some(connector) = tls_connector {
        let sni = rustls::pki_types::ServerName::try_from(server_name.to_owned())
            .with_context(|| format!("Invalid TLS SNI server name '{server_name}'"))?;
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .with_context(|| format!("TLS handshake failed with {server_addr}"))?;

        let negotiated_h1 = {
            let (_, session) = tls_stream.get_ref();
            if tracing::enabled!(target: "praeco::tls", tracing::Level::INFO) {
                let tls = common::TlsNegotiationSummary::from_common_state(session);
                tracing::info!(
                    target: "praeco::tls",
                    role = "client",
                    transport = "tls",
                    remote = %uri_authority,
                    tls_version = %tls.protocol_version,
                    cipher_suite = %tls.cipher_suite,
                    kx_group = %tls.kx_group,
                    pqc = tls.is_pqc,
                    alpn = %tls.alpn,
                    handshake = %tls.handshake_kind,
                    "TLS handshake negotiated"
                );
            }
            session.alpn_protocol() == Some(b"http/1.1".as_slice())
        };

        if negotiated_h1 {
            drop(tls_stream);
            let root_store = common::build_root_store(ca.as_deref().map(std::path::Path::new))?;
            let tls_client_config = match security {
                Protocol::Mtls => common::build_tls_client_config(
                    root_store,
                    cert.map(std::path::Path::new),
                    key.map(std::path::Path::new),
                )?,
                Protocol::Http | Protocol::Https | Protocol::Jwt => {
                    common::build_tls_client_config(root_store, None, None)?
                }
            };
            let pool_config = common::client::ClientPoolConfig::default()
                .with_idle_timeout(None)
                .with_max_idle_per_host(Some(64))
                .with_http2_only(false);
            return Ok(H2WorkerTransport::Http1Pool(Arc::new(
                common::client::build_hyper_client(tls_client_config, pool_config),
            )));
        }

        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .adaptive_window(true)
            .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
            .handshake(TokioIo::new(tls_stream))
            .await
            .context("HTTP/2 over TLS handshake failed")?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                trace!("HTTP/2 TLS connection driver closed: {e}");
            }
        });
        Ok(H2WorkerTransport::DirectH2(sender))
    } else {
        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .adaptive_window(true)
            .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
            .handshake(TokioIo::new(tcp))
            .await
            .context("HTTP/2 (h2c) handshake failed")?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                trace!("HTTP/2 (h2c) connection driver closed: {e}");
            }
        });
        Ok(H2WorkerTransport::DirectH2(sender))
    }
}

/// Sends a single HTTP/2 (or fallback HTTP/1.1) request and drains the response body zero-copy.
async fn do_request_h2(
    transport: &H2WorkerTransport,
    prepared: &PreparedRequest,
) -> Result<usize, Error> {
    let request = prepared.make_hyper_request();

    let response = match transport {
        H2WorkerTransport::DirectH2(sender) => {
            let mut sender = sender.clone();
            sender
                .ready()
                .await
                .map_err(|e| format_error_chain("HTTP/2 connection not ready", &e))?;
            sender
                .send_request(request)
                .await
                .map_err(|e| format_error_chain("Request failed", &e))?
        }
        H2WorkerTransport::Http1Pool(client) => client
            .request(request)
            .await
            .map_err(|e| format_error_chain("Request failed", &e))?,
    };

    let status = response.status();
    if !status.is_success() {
        let body_bytes = response
            .into_body()
            .collect()
            .await
            .context("Failed to read error response body")?
            .to_bytes();
        let body_str = String::from_utf8_lossy(&body_bytes);
        return Err(anyhow::anyhow!(
            "Request to {} failed with status {status}: {body_str}",
            prepared.uri
        ));
    }

    if prepared.trace_body {
        let body_bytes = response
            .into_body()
            .collect()
            .await
            .context("Failed to read response body")?
            .to_bytes();
        trace!("Response body: {}", String::from_utf8_lossy(&body_bytes));
        Ok(body_bytes.len())
    } else {
        let mut body = response.into_body();
        let mut bytes_read = 0usize;
        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.context("Failed to read response body frame")?;
            if let Some(data) = frame.data_ref() {
                bytes_read += data.len();
            }
        }
        Ok(bytes_read)
    }
}

// =============================================================================
// HTTP/3 (QUIC Multi-Connection) Path
// =============================================================================

/// Runs the multi-connection **HTTP/3** workload over QUIC (`quinn` + `h3`).
async fn run_h3(
    cli: &Cli,
    plan: &WorkloadPlan,
    prepared: Arc<PreparedRequest>,
) -> Result<(), Error> {
    if plan.connections == 0 {
        print_stats(Instant::now(), &StreamStats::default(), 0, 0);
        return Ok(());
    }

    let root_store = common::build_root_store(cli.ca.as_deref().map(std::path::Path::new))?;
    let mut tls_config = match cli.security {
        Protocol::Mtls => common::build_tls_client_config(
            root_store,
            cli.cert.as_deref().map(std::path::Path::new),
            cli.key.as_deref().map(std::path::Path::new),
        )?,
        Protocol::Http | Protocol::Https | Protocol::Jwt => {
            common::build_tls_client_config(root_store, None, None)?
        }
    };
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    let quic_client_config = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| anyhow::anyhow!("Failed to build QUIC client config: {e}"))?;

    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_client_config));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(1024u32.into());
    transport.max_concurrent_bidi_streams(1024u32.into());
    transport.receive_window(128_000_000u32.into());
    transport.send_window(128_000_000u64);
    transport.stream_receive_window(16_000_000u32.into());
    client_config.transport_config(Arc::new(transport));

    let server_addr = resolve_target_addr(&cli.uri).await?;
    let server_name = extract_server_name(&cli.uri).to_string();

    let bind_addr = if server_addr.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };

    let do_warmup = matches!(plan.mode, RunMode::Duration(_)) && !cli.no_warmup;

    // Phase 1: Establish all QUIC + HTTP/3 connections concurrently (fail-fast, no barrier deadlock).
    let connect_futs = (0..plan.connections).map(|_| {
        let client_config = client_config.clone();
        let server_name = server_name.clone();
        let prepared = Arc::clone(&prepared);
        async move {
            let mut endpoint = quinn::Endpoint::client(bind_addr)?;
            endpoint.set_default_client_config(client_config);

            trace!("HTTP/3: Connecting to {} ({})", server_name, server_addr);
            let quinn_conn = endpoint
                .connect(server_addr, &server_name)?
                .await
                .context("QUIC connection failed")?;

            if tracing::enabled!(target: "praeco::tls", tracing::Level::INFO) {
                let handshake_data = quinn_conn
                    .handshake_data()
                    .and_then(|hd| hd.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
                let negotiated_alpn = handshake_data
                    .as_ref()
                    .and_then(|d| d.protocol.as_deref())
                    .map(common::sanitize_alpn_bytes)
                    .unwrap_or(std::borrow::Cow::Borrowed("none"));
                tracing::info!(
                    target: "praeco::tls",
                    role = "client",
                    transport = "quic",
                    remote = %server_addr,
                    sni = %server_name,
                    tls_version = "TLSv1_3",
                    alpn = %negotiated_alpn,
                    "QUIC/TLS handshake negotiated"
                );
            }

            let h3_conn = h3_quinn::Connection::new(quinn_conn);
            let (mut h3_driver, send_request) = h3::client::new(h3_conn)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to create h3 client connection: {e}"))?;

            tokio::spawn(async move {
                let e = futures::future::poll_fn(|cx| h3_driver.poll_close(cx)).await;
                trace!("HTTP/3 connection driver closed: {e}");
            });

            if do_warmup {
                let _ = do_request_h3(&send_request, &prepared).await?;
            }

            Ok::<_, Error>((endpoint, send_request))
        }
    });
    let connections = futures::future::try_join_all(connect_futs).await?;

    // Phase 2: Start benchmark clock and spawn one worker task per QUIC connection.
    let start = Instant::now();
    let deadline = match plan.mode {
        RunMode::Duration(d) => Some(start + d),
        RunMode::Count(_) => None,
    };
    let mut workers: JoinSet<StreamStats> = JoinSet::new();

    for (idx, (endpoint, send_request)) in connections.into_iter().enumerate() {
        let streams = plan.streams_per_worker[idx];
        let quota = plan.quotas_per_worker[idx];
        let sample_cap = plan.sample_cap_per_stream;
        let prepared = Arc::clone(&prepared);

        workers.spawn(async move {
            let remaining = AtomicUsize::new(quota);

            let stream_futs = (0..streams).map(|_| {
                let send_request = send_request.clone();
                let prepared = Arc::clone(&prepared);
                let remaining_ref = &remaining;
                async move {
                    let mut stats = StreamStats::with_sample_capacity(sample_cap);
                    loop {
                        if let Some(dl) = deadline {
                            if Instant::now() >= dl {
                                break;
                            }
                        } else if !claim_quota(remaining_ref) {
                            break;
                        }

                        let req_start = Instant::now();
                        match do_request_h3(&send_request, &prepared).await {
                            Ok(bytes) => stats.record_ok(req_start.elapsed(), bytes, sample_cap),
                            Err(e) => {
                                stats.record_err();
                                error!("H3 request failed: {e}");
                            }
                        }
                    }
                    stats
                }
            });

            let mut stream_set: FuturesUnordered<_> = stream_futs.collect();
            let mut worker_stats = StreamStats::default();
            while let Some(s) = stream_set.next().await {
                worker_stats.merge(s);
            }
            // Keep `endpoint` alive until all stream futures finish.
            drop(endpoint);
            worker_stats
        });
    }

    let mut total_stats = StreamStats::default();
    while let Some(joined) = workers.join_next().await {
        let worker_stats = joined.context("HTTP/3 worker task panicked")?;
        total_stats.merge(worker_stats);
    }

    print_stats(start, &total_stats, plan.total_concurrency, plan.connections);

    if total_stats.failed > 0 {
        return Err(anyhow::anyhow!(
            "{} of {} H3 requests failed",
            total_stats.failed,
            total_stats.completed
        ));
    }
    Ok(())
}

/// Sends a single HTTP/3 request over an existing QUIC connection and drains the response zero-copy.
async fn do_request_h3(
    send_request: &h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    prepared: &PreparedRequest,
) -> Result<usize, Error> {
    let request = prepared.make_h3_request();

    let mut stream = send_request
        .clone()
        .send_request(request)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to send h3 request: {e}"))?;

    if prepared.has_body && !prepared.body.is_empty() {
        stream
            .send_data(prepared.body.clone())
            .await
            .map_err(|e| anyhow::anyhow!("Failed to send h3 request body: {e}"))?;
    }

    if let Err(e) = stream.finish().await {
        trace!("Hint: Failed to finish h3 stream (often benign): {e}");
    }

    let response = stream
        .recv_response()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to receive h3 response: {e}"))?;

    let status = response.status();
    if !status.is_success() || prepared.trace_body {
        let mut body_bytes = Vec::new();
        while let Some(chunk) = stream
            .recv_data()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read h3 response body: {e}"))?
        {
            body_bytes.extend_from_slice(chunk.chunk());
        }
        let body_str = String::from_utf8_lossy(&body_bytes);
        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "H3 Request to {} failed with status {status}: {body_str}",
                prepared.uri
            ));
        }
        trace!("Response body: {body_str}");
        return Ok(body_bytes.len());
    }

    let mut bytes_read = 0usize;
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to read h3 response body: {e}"))?
    {
        let rem = chunk.remaining();
        bytes_read += rem;
        chunk.advance(rem);
    }
    Ok(bytes_read)
}

// =============================================================================
// Shared Helpers
// =============================================================================

/// Atomically claims 1 unit of work from a worker-local quota without underflow.
#[inline]
fn claim_quota(remaining: &AtomicUsize) -> bool {
    loop {
        let cur = remaining.load(Ordering::Relaxed);
        if cur == 0 {
            return false;
        }
        if remaining
            .compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return true;
        }
    }
}

/// Asynchronously resolves `host:port` to a [`SocketAddr`] without blocking Tokio worker threads.
async fn resolve_target_addr(target: &str) -> Result<SocketAddr, Error> {
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok(addr);
    }
    lookup_host(target)
        .await
        .with_context(|| format!("Could not resolve server URI '{target}' to a socket address"))?
        .next()
        .with_context(|| format!("No socket address resolved for '{target}'"))
}

/// Formats an error with its full `StdError::source()` chain.
fn format_error_chain(prefix: &str, err: &dyn StdError) -> Error {
    let mut msg = format!("{prefix}: {err}");
    let mut current = err.source();
    while let Some(src) = current {
        msg.push_str(&format!(" -> {src}"));
        current = src.source();
    }
    anyhow::anyhow!(msg)
}

/// Reads a JWT token from the file specified by `--jwt`, trimming whitespace.
fn read_jwt(cli: &Cli) -> Result<Option<String>, Error> {
    if cli.security == Protocol::Jwt {
        let path = cli
            .jwt
            .as_deref()
            .context("--jwt <jwt file> must be set for JWT")?;
        let token = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read JWT file '{path}'"))?
            .trim()
            .to_string();
        Ok(Some(token))
    } else {
        Ok(None)
    }
}

/// Constructs the full request URI from the CLI flags.
fn build_uri(cli: &Cli) -> Result<Uri, Error> {
    let scheme = match cli.security {
        Protocol::Https | Protocol::Mtls | Protocol::Jwt => "https",
        Protocol::Http => "http",
    };
    let raw = format!("{scheme}://{}{}", cli.uri, cli.path);
    let uri: Uri = raw
        .parse()
        .with_context(|| format!("Invalid target URI '{raw}'"))?;
    trace!("Built URI: {uri}");
    Ok(uri)
}

/// Extracts the SNI / server host name from `host:port`, `[ipv6]:port`, or bare hosts.
fn extract_server_name(target: &str) -> &str {
    if let Some(rest) = target.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
    {
        return host;
    }
    if target.matches(':').count() > 1 {
        return target;
    }
    target.split(':').next().unwrap_or(target)
}

/// Computes `(p50_us, p95_us, p99_us)` from a mutable slice of microsecond latency samples.
fn compute_percentiles_us(samples: &mut [u32]) -> Option<(u32, u32, u32)> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_unstable();
    let idx = |pct: usize| -> u32 {
        let pos = ((samples.len() - 1) * pct) / 100;
        samples[pos]
    };
    Some((idx(50), idx(95), idx(99)))
}

/// Formats a microsecond latency value cleanly as `us` (< 1000 us) or `ms` (>= 1000 us).
fn format_latency_us(us: f64) -> String {
    if us >= 1_000.0 {
        format!("{:.2}ms", us / 1_000.0)
    } else {
        format!("{us:.1}us")
    }
}

/// Prints throughput and latency percentile statistics after all workers complete.
///
/// Preserves the legacy two-line summary format for script compatibility while
/// appending per-request latency percentiles (`avg`, `p50`, `p95`, `p99`) and payload rate.
fn print_stats(start: Instant, stats: &StreamStats, concurrency: usize, connections: usize) {
    let duration = start.elapsed();
    let secs = duration.as_secs_f64().max(1e-9);
    let total_requests = stats.completed;
    let failed = stats.failed;
    let mean = total_requests as f64 / secs;
    let per_req_us = if mean > 0.0 { 1_000_000.0 / mean } else { 0.0 };

    let ok_count = total_requests.saturating_sub(failed);
    let avg_lat_us = if ok_count > 0 {
        (stats.total_latency_ns as f64 / ok_count as f64) / 1_000.0
    } else {
        0.0
    };

    let mut samples = stats.latencies_us.clone();
    let pct_line = if let Some((p50, p95, p99)) = compute_percentiles_us(&mut samples) {
        let mib = stats.bytes_read as f64 / (1024.0 * 1024.0);
        let mib_s = mib / secs;
        format!(
            "\nLatency: avg={}, p50={}, p95={}, p99={} | Connections: {} | Body read: {:.2} MiB ({:.2} MiB/s)",
            format_latency_us(avg_lat_us),
            format_latency_us(f64::from(p50)),
            format_latency_us(f64::from(p95)),
            format_latency_us(f64::from(p99)),
            connections,
            mib,
            mib_s,
        )
    } else {
        String::new()
    };

    tracing::info!(
        "\nDuration: {}ms with {} total requests ({} failed) at concurrency {}\nMean requests per second: {mean:.0}  --> per request: {per_req_us:.1}us{pct_line}",
        duration.as_millis(),
        total_requests,
        failed,
        concurrency,
    );
}

/// Sliding-window task executor retained for unit-tested bounded concurrency primitives.
#[cfg_attr(not(test), allow(dead_code))]
async fn run_sliding_window<F, Fut>(
    total_requests: usize,
    concurrency: usize,
    err_prefix: &str,
    mut make_future: F,
) -> usize
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<usize, Error>>,
{
    if concurrency == 0 || total_requests == 0 {
        return 0;
    }

    let mut futs = FuturesUnordered::new();
    let mut completed = 0;
    let mut launched = 0;
    let mut failed = 0;

    let first_batch = std::cmp::min(concurrency, total_requests);
    for _ in 0..first_batch {
        futs.push(make_future());
        launched += 1;
    }

    while completed < total_requests {
        let Some(res) = futs.next().await else {
            break;
        };
        completed += 1;
        if let Err(e) = res {
            failed += 1;
            error!("{err_prefix}: {e}");
        }
        if launched < total_requests {
            futs.push(make_future());
            launched += 1;
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_rejects_zero_num_parallel_connections_and_streams() {
        assert!(Cli::try_parse_from(["client", "--num-parallel", "0"]).is_err());
        assert!(Cli::try_parse_from(["client", "--connections", "0"]).is_err());
        assert!(Cli::try_parse_from(["client", "--streams", "0"]).is_err());

        let ok = Cli::try_parse_from([
            "client",
            "--num-parallel",
            "64",
            "--connections",
            "16",
            "--streams",
            "32",
            "-d",
            "5s",
            "--body",
            r#"{"ping":"praeco"}"#,
            "--content-type",
            "application/json",
        ])
        .expect("valid benchmark CLI args");
        assert_eq!(ok.num_parallel, 64);
        assert_eq!(ok.connections, Some(16));
        assert_eq!(ok.streams, Some(32));
        assert_eq!(ok.duration.as_deref(), Some("5s"));
    }

    #[test]
    fn test_parse_duration_units_and_zero_rejection() {
        assert_eq!(parse_duration("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("7").unwrap(), Duration::from_secs(7));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("0ms").is_err());
        assert!(parse_duration("").is_err());
        assert!(parse_duration("abc").is_err());
    }

    #[test]
    fn test_plan_workload_diagnostic_vs_multi_connection_benchmark() {
        // 1. Small diagnostic run (`-i 1`) stays on 1 connection
        let cli_single = Cli::try_parse_from(["client", "-i", "1"]).unwrap();
        let plan_single = plan_workload(&cli_single).unwrap();
        assert_eq!(plan_single.connections, 1);
        assert_eq!(plan_single.quotas_per_worker, vec![1]);

        // 2. Explicit `--connections 8 --streams 32 -d 3s` gives 8 * 32 = 256 total concurrency
        let cli_bench = Cli::try_parse_from([
            "client",
            "--connections",
            "8",
            "--streams",
            "32",
            "-d",
            "3s",
        ])
        .unwrap();
        let plan_bench = plan_workload(&cli_bench).unwrap();
        assert_eq!(plan_bench.mode, RunMode::Duration(Duration::from_secs(3)));
        assert_eq!(plan_bench.connections, 8);
        assert_eq!(plan_bench.streams_per_worker, vec![32; 8]);
        assert_eq!(plan_bench.total_concurrency, 256);

        // 3. Exact quota splitting across connections (`-i 10 --connections 3`)
        let cli_split =
            Cli::try_parse_from(["client", "-i", "10", "--connections", "3", "--num-parallel", "9"])
                .unwrap();
        let plan_split = plan_workload(&cli_split).unwrap();
        assert_eq!(plan_split.connections, 3);
        assert_eq!(plan_split.quotas_per_worker.iter().sum::<usize>(), 10);
        assert_eq!(plan_split.streams_per_worker, vec![3, 3, 3]);
    }

    #[test]
    fn test_prepared_request_zero_alloc_cloning_and_headers() {
        let cli_get = Cli::try_parse_from(["client", "-s", "http", "-u", "127.0.0.1:18180", "-p", "/"])
            .unwrap();
        let prep_get = PreparedRequest::from_cli(&cli_get).unwrap();
        assert!(!prep_get.has_body);
        assert!(prep_get.headers.is_empty());
        let req_get = prep_get.make_hyper_request();
        assert_eq!(req_get.method(), Method::GET);
        assert_eq!(req_get.uri(), "http://127.0.0.1:18180/");

        let cli_post = Cli::try_parse_from([
            "client",
            "-s",
            "http",
            "-m",
            "post",
            "--body",
            r#"{"k":1}"#,
            "--content-type",
            "application/json",
        ])
        .unwrap();
        let prep_post = PreparedRequest::from_cli(&cli_post).unwrap();
        assert!(prep_post.has_body);
        assert_eq!(prep_post.body.as_ref(), br#"{"k":1}"#);
        let req_post = prep_post.make_hyper_request();
        assert_eq!(req_post.method(), Method::POST);
        assert_eq!(
            req_post.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
    }

    #[test]
    fn test_compute_percentiles_us() {
        assert_eq!(compute_percentiles_us(&mut []), None);
        let mut samples: Vec<u32> = (1..=100).rev().collect();
        let (p50, p95, p99) = compute_percentiles_us(&mut samples).unwrap();
        assert_eq!(p50, 50);
        assert_eq!(p95, 95);
        assert_eq!(p99, 99);
    }

    #[test]
    fn test_extract_server_name_handles_ipv6_ipv4_and_dns() {
        assert_eq!(extract_server_name("[::1]:1337"), "::1");
        assert_eq!(extract_server_name("[::1]"), "::1");
        assert_eq!(extract_server_name("::1"), "::1");
        assert_eq!(extract_server_name("example.com:8443"), "example.com");
        assert_eq!(extract_server_name("127.0.0.1:1337"), "127.0.0.1");
        assert_eq!(extract_server_name("localhost"), "localhost");
    }

    #[tokio::test]
    async fn test_run_sliding_window_zero_concurrency_returns_immediately() {
        let failed = tokio::time::timeout(
            Duration::from_secs(1),
            run_sliding_window(10, 0, "err", || async { Ok(0usize) }),
        )
        .await
        .expect("run_sliding_window with concurrency=0 must not spin");
        assert_eq!(failed, 0);
    }

    #[tokio::test]
    async fn test_run_sliding_window_counts_failures() {
        let count = Arc::new(AtomicUsize::new(0));
        let failed = run_sliding_window(5, 2, "test err", || {
            let c = count.clone();
            async move {
                let idx = c.fetch_add(1, Ordering::Relaxed);
                if idx.is_multiple_of(2) {
                    Err(anyhow::anyhow!("boom"))
                } else {
                    Ok(42usize)
                }
            }
        })
        .await;
        assert_eq!(failed, 3);
    }
}
