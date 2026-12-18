//! # Server Configuration
//!
//! Defines the TOML-driven configuration model for the entire server
//! application. The [`Config`] struct is the root, containing global settings
//! and a list of [`ServerConfig`] instances — each describing one logical
//! server (listener + middleware stack + base service).
//!
//! ## Configuration Lifecycle
//!
//! 1. **Read** – [`Config::init`] reads a TOML file from disk.
//! 2. **Deserialize** – The file is parsed into the `Config` / `ServerConfig`
//!    struct hierarchy via `serde` + `toml`.
//! 3. **Finalize** – [`ServerConfig::finalize`] performs post-deserialization
//!    setup: route parsing, regex compilation, and validation.
//! 4. **Freeze** – The config is stored in a global [`OnceLock`] so that all
//!    server tasks can borrow it with `'static` lifetime.
//!
//! ## Global Access
//!
//! After [`Config::init`] succeeds, any code can call [`Config::global()`] to
//! obtain a `&'static Config` reference.

use anyhow::{Context, Error};
use arc_swap::ArcSwap;
use bytes::Bytes;
use hyper::{Method, StatusCode, Uri, header::HeaderValue};
use regex::Regex;
use rustls::sign::CertifiedKey;
use serde::Deserialize;
use smallvec::SmallVec;
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::SocketAddr,
    sync::{Arc, OnceLock},
};

/// The global singleton holder for the parsed configuration.
///
/// Initialised by [`Config::init`] and atomically swapped on `SIGHUP` hot-reloads
/// via [`Config::update_global`] so readers calling [`Config::try_global`] or
/// [`Config::global`] always observe the latest validated configuration.
static CONFIG: OnceLock<ArcSwap<Config>> = OnceLock::new();

// ============================================================================
//  Core Enums
// ============================================================================

/// Represents the different authorization levels for a user based on their
/// mTLS certificate OIDs or JWT token claims.
///
/// The variant names match the TOML configuration (PascalCase) thanks to
/// `#[serde(rename_all = "PascalCase")]`.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq, Hash)]
#[serde(transparent)]
pub struct UserRole(pub String);

impl UserRole {
    /// Default role for unidentified or low-privileged clients.
    pub fn guest() -> Self {
        Self("Guest".to_string())
    }
}

/// Stack-allocated role vector: holds up to `N` (default 6) roles on the stack without heap allocation.
pub type RoleVec<const N: usize = 6> = smallvec::SmallVec<[UserRole; N]>;

/// The transport protocol for a server instance.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// Plain-text HTTP (no TLS). **Only for development / testing.**
    #[default]
    Http,
    /// TLS-encrypted HTTPS (HTTP/1.1 + HTTP/2 + HTTP/3).
    Https,
}

/// Configurable log threshold for global, per-server, or per-logger-layer filtering.
///
/// When omitted (`None`), Praeco inherits the active global log filter (`RUST_LOG`
/// or the default `"info"` directive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    /// Emit `TRACE`, `DEBUG`, `INFO`, `WARN`, and `ERROR` events.
    Trace,
    /// Emit `DEBUG`, `INFO`, `WARN`, and `ERROR` events.
    Debug,
    /// Emit `INFO`, `WARN`, and `ERROR` events.
    Info,
    /// Emit `WARN` and `ERROR` events.
    Warn,
    /// Emit only `ERROR` events.
    Error,
    /// Suppress all log events for this scope.
    Off,
}

impl LogLevel {
    /// Parses a case-insensitive log level string (`trace`, `debug`, `info`, `warn`, `warning`, `error`, `off`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trace" => Some(Self::Trace),
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" => Some(Self::Error),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Returns the canonical lowercase directive string for this level.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Off => "off",
        }
    }

    /// Returns `true` if an event at `level` should be emitted under `self`.
    ///
    /// Uses an explicit severity match because `tracing::Level::Ord` orders by verbosity
    /// (`ERROR < WARN < INFO < DEBUG < TRACE`).
    pub const fn allows(self, level: tracing::Level) -> bool {
        match self {
            Self::Trace => true,
            Self::Debug => matches!(
                level,
                tracing::Level::DEBUG
                    | tracing::Level::INFO
                    | tracing::Level::WARN
                    | tracing::Level::ERROR
            ),
            Self::Info => matches!(
                level,
                tracing::Level::INFO | tracing::Level::WARN | tracing::Level::ERROR
            ),
            Self::Warn => matches!(level, tracing::Level::WARN | tracing::Level::ERROR),
            Self::Error => matches!(level, tracing::Level::ERROR),
            Self::Off => false,
        }
    }

    const fn to_atomic_code(self) -> u8 {
        match self {
            Self::Trace => 1,
            Self::Debug => 2,
            Self::Info => 3,
            Self::Warn => 4,
            Self::Error => 5,
            Self::Off => 6,
        }
    }

    const fn from_atomic_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Trace),
            2 => Some(Self::Debug),
            3 => Some(Self::Info),
            4 => Some(Self::Warn),
            5 => Some(Self::Error),
            6 => Some(Self::Off),
            _ => None,
        }
    }
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LogLevel {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid log_level '{raw}'; expected one of: trace, debug, info, warn, error, off"
            ))
        })
    }
}

/// The base service type that sits at the bottom of the middleware stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[non_exhaustive]
pub enum ServiceType {
    /// A diagnostic echo service for load testing.
    #[default]
    Echo,
    /// A reverse-proxy router with RBAC and URI rewriting.
    Router,
    /// An Identity Provider that issues JWTs (e.g. for mTLS to JWT or DeviceAuth).
    Idp,
    /// A static file server for serving SPAs and assets directly from disk.
    StaticFiles,
    /// An internal admin & telemetry service (`/status`, `/upstreams`, `/metrics`, `/healthz`).
    Admin,
    /// An embedded in-process web handler registered via [`ServiceRegistry`](crate::ServiceRegistry).
    Web,
}

/// How clients authenticate with this server instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
pub enum AuthenticationMethod {
    /// No authentication required.
    #[default]
    #[serde(alias = "", alias = "None")]
    None,
    /// JWT bearer-token authentication.
    #[serde(alias = "JWT")]
    Jwt,
    /// Optional JWT bearer-token authentication — missing tokens pass through unauthenticated,
    /// while invalid, expired, or revoked tokens are still rejected with 401.
    #[serde(alias = "OptionalJWT")]
    OptionalJwt,
    /// Mutual TLS (mTLS) — client must present a valid certificate.
    #[serde(alias = "ClientCert", alias = "mTLS")]
    ClientCert,
    /// Optional Mutual TLS (mTLS) — client may present a valid certificate, but connection succeeds without it.
    #[serde(alias = "OptionalClientCert")]
    OptionalClientCert,
}

// ============================================================================
//  Root Configuration
// ============================================================================

/// The root configuration structure for the server application.
///
/// Deserialized from a TOML file by [`Config::init`]. Holds global settings
/// (OID mappings, Tokio threads, log directory) and a list of
/// [`ServerConfig`] instances.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// List of file globs to include (e.g., ["conf.d/*.toml"]).
    #[serde(default)]
    pub includes: Vec<String>,
    
    /// List of server configurations to be spawned.
    #[serde(rename = "Server", default)]
    pub servers: Vec<ServerConfig>,
    /// Optional override for the number of Tokio worker threads.
    /// Defaults to the number of logical CPUs if `None`.
    pub tokio_threads: Option<usize>,
    /// Directory where log files will be stored (if file logging is enabled).
    pub log_dir: Option<String>,
    /// Whether to emit ANSI-formatted logs to standard output (stdout).
    /// Defaults to `true` when omitted. Set to `false` for file-only (`log_dir`),
    /// OTLP-only (`enable_opentelemetry = true`), or completely silent operation.
    #[serde(default)]
    pub log_stdout: Option<bool>,
    /// Optional global log level fallback used when `RUST_LOG` is unset and inherited
    /// by servers that do not specify their own `log_level`.
    #[serde(default)]
    pub log_level: Option<LogLevel>,
    /// The base OID prefix for custom PKI extensions
    /// (e.g. `"2.25"` for UUID-based OIDs).
    pub pki_base_oid: Option<String>,
    /// Flag to enable or disable OpenTelemetry Tracing (Jaeger)
    pub enable_opentelemetry: Option<bool>,
    /// Jaeger OTLP gRPC endpoint (default: "http://localhost:4317")
    pub jaeger_endpoint: Option<String>,
    /// Log level for traces exported to Jaeger (default: "info")
    pub otel_log_level: Option<String>,
    /// Sampling ratio for OTLP traces (0.0 to 1.0, default: 1.0 = AlwaysOn)
    pub otel_sample_ratio: Option<f64>,

    /// Process-wide W-TinyLFU HTTP response cache configuration shared across all servers.
    #[serde(default, alias = "Cache")]
    pub cache: Option<GlobalCacheConfig>,

    /// Pre-parsed integer representation of [`pki_base_oid`](Config::pki_base_oid).
    /// Computed in [`Config::init`] for fast OID prefix matching in
    /// [`extract_oids_from_cert`](crate::tls_conf::extract_oids_from_cert).
    #[serde(skip)]
    pub parsed_pki_base_oid: Option<Vec<u64>>,
}

// ============================================================================
//  Per-Server Configuration
// ============================================================================

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    pub target_url: String,
    pub sni_domain: String,
    pub client_cert_path: String,
    pub client_key_path: String,
    pub ca_cert_path: String,
    /// Maximum concurrent Yamux multiplexed streams over the tunnel connection.
    /// Defaults to 4096 (replaces Yamux default of 512).
    #[serde(default)]
    pub max_yamux_streams: Option<usize>,
    /// Whether to enable PROXY-Protocol v2 negotiation for propagating real client IP addresses.
    /// Defaults to true.
    #[serde(default = "default_true")]
    pub proxy_protocol: bool,
}

/// Configuration for a single server instance (one listener address).
///
/// Each `ServerConfig` produces one TCP listener (and optionally one UDP
/// listener for HTTP/3). The middleware stack and base service are built from
/// the fields defined here.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Human-readable name used in all log/trace output.
    pub name: String,

    /// Static reference to the name (populated in `finalize`) to avoid cloning in middleware.
    #[serde(skip)]
    pub static_name: Option<&'static str>,

    /// IP address to bind to. The special value `"local"` resolves to the
    /// machine's primary local IP at startup. Optional if a `tunnel` is configured.
    #[serde(default)]
    pub ip: Option<String>,
    /// TCP/UDP port to listen on. Optional if a `tunnel` is configured.
    #[serde(default)]
    pub port: Option<u16>,
    
    /// Optional Tunnel configuration for Outbound Zero-Trust connections (SNI Relay)
    #[serde(default)]
    pub tunnel: Option<TunnelConfig>,
    /// Whether this server instance should be started. Defaults to `true`.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// The base service type (Echo, Router, Idp, StaticFiles, Admin, or Web).
    #[serde(default)]
    pub service: ServiceType,
    /// Registered [`ServiceRegistry`](crate::ServiceRegistry) handler name when `service = "Web"`.
    #[serde(default)]
    pub web_handler: Option<String>,
    /// Transport protocol (HTTP or HTTPS).
    #[serde(default)]
    pub protocol: Protocol,
    /// Optional per-server minimum log level (`trace`, `debug`, `info`, `warn`, `error`, `off`).
    /// When omitted (`None`), inherits the global `log_level` (or `RUST_LOG` / `"info"`).
    #[serde(default)]
    pub log_level: Option<LogLevel>,
    /// Authentication method (None, JWT, or ClientCert/mTLS).
    #[serde(default)]
    pub authentication: AuthenticationMethod,

    /// Map of specific OID suffixes to [`UserRole`] variants for RBAC on this server.
    /// Example: `{"1" = "Admin", "2" = "Viewer"}`.
    #[serde(default)]
    pub oid_mapping: HashMap<String, UserRole>,

    /// Optional per-server PKI Base Object Identifier (OID) overriding the global
    /// `pki_base_oid` in `Config.toml` (e.g. `"1.3.6.1.4.1.32473"`).
    ///
    /// When omitted, the global [`Config::pki_base_oid`] is used as fallback.
    #[serde(default)]
    pub pki_base_oid: Option<String>,

    /// Server TLS certificate and key paths (required for HTTPS).
    pub server_certs: Option<ServerCertConfig>,
    /// Client CA certificates for mTLS verification.
    pub client_certs: Option<Vec<ClientCertConfig>>,

    /// Configuration for forwarding client certificate details to the backend.
    pub client_cert_forwarding: Option<ClientCertForwardingConfig>,

    /// Connection limits for TCP/QUIC listeners (default: 10,000 global, 100 per IP).
    #[serde(default, alias = "ConnectionLimits")]
    pub connection_limits: ConnectionLimitsConfig,

    /// Maximum time in seconds to drain in-flight connections on shutdown or
    /// hot-reload restart before remaining tasks are aborted (default: `10`).
    #[serde(default = "default_graceful_shutdown_timeout_seconds")]
    pub graceful_shutdown_timeout_seconds: u64,

    /// Middleware layer configuration (names + per-layer settings).
    #[serde(rename = "Layers")]
    pub layers: Layers,

    /// Optional regex-based allowed path rules for the Inspection layer.
    #[serde(rename = "AllowedPathes")]
    pub allowed_pathes: Option<AllowedPathes>,

    /// Mapping of path prefixes to backend targets (Reverse Proxy logic).
    #[serde(rename = "ReverseRoutes")]
    pub rev_routes: Option<HashMap<String, RouteConfig>>,

    /// Granular path- and method-based Role-Based Access Control (RBAC) rules.
    ///
    /// Maps patterns (`"/api/*"`, `"GET /users/*"`, exact paths, or prefix wildcards ending with `*`)
    /// to required roles. An empty list `[]` acts as an explicit Deny-All rule, and `["*"]` permits
    /// any caller. Enforced fail-closed by the `"Rbac"` middleware layer.
    #[serde(default, rename = "Rbac", alias = "rbac")]
    pub rbac: Option<HashMap<String, Vec<UserRole>>>,

    /// Additional parameters for the Router service (upstream protocol,
    /// auth settings, TLS for upstream connections).
    #[serde(rename = "RouterParams")]
    pub router_params: Option<RouterParams>,

    /// Additional parameters for the IdP service (JWT signing key, expiration, etc.).
    #[serde(rename = "IdpParams")]
    pub idp_params: Option<IdpParams>,

    /// Additional parameters for the StaticFiles service (root directory, fallback behavior).
    #[serde(rename = "StaticFilesParams")]
    pub static_files_params: Option<StaticFilesParams>,

    /// Pre-parsed and sorted reverse-proxy routes. Computed in [`ServerConfig::finalize`].
    #[serde(skip)]
    pub parsed_routes: Vec<ParsedRoute>,

    /// Pre-compiled regex patterns for the Inspection layer. Computed in
    /// [`ServerConfig::finalize`].
    #[serde(skip)]
    pub compiled_allowed_pathes: Option<Arc<CompiledAllowedPathes>>,

    /// Pre-compiled RBAC lookup structure computed in [`ServerConfig::finalize`].
    #[serde(skip)]
    pub compiled_rbac: Option<Arc<CompiledRbac>>,

    /// The loaded TLS private key + certificate chain. Computed in
    /// [`ServerConfig::finalize`] if HTTPS matches.
    #[serde(skip)]
    pub certified_key: Option<Arc<CertifiedKey>>,

    /// Per-server lock-free request and security block counters.
    #[serde(skip)]
    pub metrics: Arc<ServerMetrics>,

    /// Cached X.509 certificate and CRL expiration metadata extracted in [`ServerConfig::finalize`].
    #[serde(skip)]
    pub pki_info: ServerPkiInfo,

    /// Pre-parsed base OID components for this server (`server.pki_base_oid` or
    /// fallback to [`Config::parsed_pki_base_oid`]).
    #[serde(skip)]
    pub parsed_pki_base_oid: Option<Vec<u64>>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            static_name: None,
            ip: None,
            port: None,
            tunnel: None,
            enabled: true,
            service: ServiceType::default(),
            web_handler: None,
            protocol: Protocol::default(),
            log_level: None,
            authentication: AuthenticationMethod::default(),
            oid_mapping: HashMap::new(),
            server_certs: None,
            client_certs: None,
            client_cert_forwarding: None,
            connection_limits: ConnectionLimitsConfig::default(),
            graceful_shutdown_timeout_seconds: default_graceful_shutdown_timeout_seconds(),
            layers: Layers::default(),
            allowed_pathes: None,
            rev_routes: None,
            rbac: None,
            router_params: None,
            idp_params: None,
            static_files_params: None,
            parsed_routes: Vec::new(),
            compiled_allowed_pathes: None,
            compiled_rbac: None,
            certified_key: None,
            metrics: Arc::new(ServerMetrics::default()),
            pki_info: ServerPkiInfo::default(),
            pki_base_oid: None,
            parsed_pki_base_oid: None,
        }
    }
}

static SERVER_METRICS_REGISTRY: OnceLock<dashmap::DashMap<String, Arc<ServerMetrics>>> =
    OnceLock::new();
static HAS_PER_SERVER_LOG_LEVEL_OVERRIDES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn metrics_registry() -> &'static dashmap::DashMap<String, Arc<ServerMetrics>> {
    SERVER_METRICS_REGISTRY.get_or_init(dashmap::DashMap::new)
}

mod resilience;
pub use resilience::{CachedDescriptorPool, LbStrategy, RouteTarget, UpstreamNode};
use resilience::EmaState;

/// Lock-free per-server operational and security counters (`Ordering::Relaxed`).
#[derive(Debug, Default)]
pub struct ServerMetrics {
    /// Total HTTP/gRPC requests received by this server instance.
    pub total_requests: std::sync::atomic::AtomicU64,
    /// Active TCP/QUIC/Tunnel connections currently tracked by `ConnectionTracker`.
    pub active_connections: std::sync::atomic::AtomicUsize,
    /// Connections dropped because the global connection limit was reached.
    pub connections_rejected_global: std::sync::atomic::AtomicU64,
    /// Connections dropped because the per-IP connection limit was reached.
    pub connections_rejected_ip: std::sync::atomic::AtomicU64,
    /// Requests blocked by `IpFilterLayer` (`403 Forbidden`).
    pub blocked_ip_filter: std::sync::atomic::AtomicU64,
    /// Requests blocked by `InspectionLayer` (`403 Forbidden`).
    pub blocked_inspection: std::sync::atomic::AtomicU64,
    /// Requests blocked by `PathSanitizerLayer` or router URI canonicalization (`400 Bad Request`).
    pub blocked_path_sanitizer: std::sync::atomic::AtomicU64,
    /// Requests rejected by `JwtAuthLayer` (`401 Unauthorized` / `302 Redirect`).
    pub blocked_jwt_auth: std::sync::atomic::AtomicU64,
    /// Requests rejected by `CompiledRbac` or route-level RBAC (`403 Forbidden`).
    pub blocked_auth_rbac: std::sync::atomic::AtomicU64,
    /// Requests shed by `SimpleRateLimiter` or `TokenBucketRateLimiter` (`429`).
    pub rate_limited: std::sync::atomic::AtomicU64,
    /// Requests shed or timed out by `ConcurrencyLimitLayer` (`503`).
    pub concurrency_limited: std::sync::atomic::AtomicU64,
    /// Requests rejected by `MaxPayloadLayer` (`413`).
    pub payload_too_large: std::sync::atomic::AtomicU64,
    /// Compressed request streams aborted by `SrvDecompressionLayer` bomb protection.
    pub decompression_limit_exceeded: std::sync::atomic::AtomicU64,
    /// Completed responses with HTTP `2xx` status.
    pub responses_2xx: std::sync::atomic::AtomicU64,
    /// Completed responses with HTTP `3xx` status.
    pub responses_3xx: std::sync::atomic::AtomicU64,
    /// Completed responses with HTTP `4xx` status.
    pub responses_4xx: std::sync::atomic::AtomicU64,
    /// Completed responses with HTTP `5xx` status.
    pub responses_5xx: std::sync::atomic::AtomicU64,
    /// Most recent observed request latency in milliseconds.
    pub last_response_ms: std::sync::atomic::AtomicU64,
    /// Exponential moving average request latency in milliseconds.
    pub ema_response_ms: std::sync::atomic::AtomicU64,
    /// Cache hits served from the shared W-TinyLFU response cache.
    pub cache_hits: std::sync::atomic::AtomicU64,
    /// Cache misses populated by this server as singleflight leader.
    pub cache_misses: std::sync::atomic::AtomicU64,
    /// Cache misses coalesced onto an in-flight leader via singleflight.
    pub cache_coalesced: std::sync::atomic::AtomicU64,
    /// Requests that bypassed caching (uncacheable headers, streaming, or missing subject).
    pub cache_bypasses: std::sync::atomic::AtomicU64,
    /// Declarative cache namespace invalidation events triggered by successful mutations on this server.
    pub cache_invalidations: std::sync::atomic::AtomicU64,
    /// Cache hits served from the optional L2 (Dragonfly/Redis) tier.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub cache_l2_hits: std::sync::atomic::AtomicU64,
    /// Cache misses observed when probing the optional L2 tier.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub cache_l2_misses: std::sync::atomic::AtomicU64,
    /// L2 read/circuit-breaker failures handled fail-open.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub cache_l2_errors: std::sync::atomic::AtomicU64,
    /// L2 write attempts dropped due to open circuit, byte budget, or mailbox backpressure.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub cache_l2_writes_dropped: std::sync::atomic::AtomicU64,
    /// Completed inbound TLS handshakes negotiating a post-quantum or hybrid ML-KEM group.
    pub tls_handshakes_pqc: std::sync::atomic::AtomicU64,
    /// Completed inbound TLS handshakes negotiating a classical key-exchange group (or TLS 1.2 resumption without KX).
    pub tls_handshakes_classical: std::sync::atomic::AtomicU64,
    /// Completed inbound TLS handshakes using session resumption (`HandshakeKind::Resumed`).
    pub tls_handshakes_resumed: std::sync::atomic::AtomicU64,
    /// Packed microsecond EMA state distinguishing uninitialized from 0 ms (`Q2-08`).
    ema_state: EmaState,
    /// Effective per-server minimum log level encoded as an atomic code (`0` = inherit global).
    effective_log_level_code: std::sync::atomic::AtomicU8,
}

impl ServerMetrics {
    /// Returns (or creates) the shared `Arc<ServerMetrics>` for `server_name`.
    pub fn for_server(server_name: &str) -> Arc<Self> {
        if let Some(existing) = metrics_registry().get(server_name) {
            return existing.value().clone();
        }
        metrics_registry()
            .entry(server_name.to_string())
            .or_insert_with(|| Arc::new(Self::default()))
            .value()
            .clone()
    }

    /// Updates the atomic per-server log-level override for fast runtime checks.
    pub fn set_server_log_level(&self, level: Option<LogLevel>) {
        let code = level.map_or(0, LogLevel::to_atomic_code);
        self.effective_log_level_code
            .store(code, std::sync::atomic::Ordering::Release);
        if level.is_some() {
            HAS_PER_SERVER_LOG_LEVEL_OVERRIDES.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    /// Returns the active per-server minimum log level, or `None` when inheriting global.
    #[inline]
    pub fn server_log_level(&self) -> Option<LogLevel> {
        LogLevel::from_atomic_code(
            self.effective_log_level_code
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Returns `true` if `level` should be emitted for this server (`None` inherits global).
    #[inline]
    pub fn allows_server_log_level(&self, level: tracing::Level) -> bool {
        match self.server_log_level() {
            Some(min_level) => min_level.allows(level),
            None => true,
        }
    }

    /// Returns `true` if at least one active server has an explicit `log_level` override.
    #[inline]
    pub fn has_per_server_log_level_overrides() -> bool {
        HAS_PER_SERVER_LOG_LEVEL_OVERRIDES.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[inline]
    pub fn inc_total_requests(server_name: &str) {
        Self::for_server(server_name)
            .total_requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_blocked_ip_filter(server_name: &str) {
        Self::for_server(server_name)
            .blocked_ip_filter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_blocked_inspection(server_name: &str) {
        Self::for_server(server_name)
            .blocked_inspection
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_blocked_path_sanitizer(server_name: &str) {
        Self::for_server(server_name)
            .blocked_path_sanitizer
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_blocked_jwt_auth(server_name: &str) {
        Self::for_server(server_name)
            .blocked_jwt_auth
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_blocked_auth_rbac(server_name: &str) {
        Self::for_server(server_name)
            .blocked_auth_rbac
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_rate_limited(server_name: &str) {
        Self::for_server(server_name)
            .rate_limited
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_concurrency_limited(server_name: &str) {
        Self::for_server(server_name)
            .concurrency_limited
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_payload_too_large(server_name: &str) {
        Self::for_server(server_name)
            .payload_too_large
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_decompression_limit_exceeded(server_name: &str) {
        Self::for_server(server_name)
            .decompression_limit_exceeded
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_hit(server_name: &str) {
        Self::for_server(server_name)
            .cache_hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_miss(server_name: &str) {
        Self::for_server(server_name)
            .cache_misses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_coalesced(server_name: &str) {
        Self::for_server(server_name)
            .cache_coalesced
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_bypass(server_name: &str) {
        Self::for_server(server_name)
            .cache_bypasses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Increments the declarative cache invalidation counter for `server_name`.
    #[inline]
    pub fn inc_cache_invalidation(server_name: &str) {
        Self::for_server(server_name)
            .cache_invalidations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Increments the L2 cache hit counter for `server_name`.
    #[cfg(feature = "cache-l2-dragonfly")]
    #[inline]
    pub fn inc_cache_l2_hit(server_name: &str) {
        Self::for_server(server_name)
            .cache_l2_hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Increments the L2 cache miss counter for `server_name`.
    #[cfg(feature = "cache-l2-dragonfly")]
    #[inline]
    pub fn inc_cache_l2_miss(server_name: &str) {
        Self::for_server(server_name)
            .cache_l2_misses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Increments the L2 fail-open error/unavailable counter for `server_name`.
    #[cfg(feature = "cache-l2-dragonfly")]
    #[inline]
    pub fn inc_cache_l2_error(server_name: &str) {
        Self::for_server(server_name)
            .cache_l2_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Increments the dropped L2 write counter for `server_name`.
    #[cfg(feature = "cache-l2-dragonfly")]
    #[inline]
    pub fn inc_cache_l2_write_dropped(server_name: &str) {
        Self::for_server(server_name)
            .cache_l2_writes_dropped
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Records an inbound `rustls` TLS handshake outcome (post-quantum/hybrid vs. classical
    /// key exchange, plus session resumption) in this server's lock-free metrics.
    #[inline]
    pub fn record_tls_handshake(server_name: &str, is_pqc: bool, is_resumed: bool) {
        let metrics = Self::for_server(server_name);
        if is_pqc {
            metrics
                .tls_handshakes_pqc
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else {
            metrics
                .tls_handshakes_classical
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if is_resumed {
            metrics
                .tls_handshakes_resumed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Records the HTTP status class and end-to-end latency for a completed response.
    #[inline]
    pub fn record_response(server_name: &str, status_code: u16, latency_ms: u64) {
        Self::for_server(server_name).record_completed_response(status_code, latency_ms);
    }

    /// Records the HTTP status class and end-to-end latency directly on a pre-resolved [`ServerMetrics`] handle.
    #[inline]
    pub fn record_completed_response(&self, status_code: u16, latency_ms: u64) {
        match status_code {
            200..=299 => {
                self.responses_2xx
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            300..=399 => {
                self.responses_3xx
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            400..=499 => {
                self.responses_4xx
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            500..=599 => {
                self.responses_5xx
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            _ => {}
        }
        self.ema_state
            .update(&self.last_response_ms, &self.ema_response_ms, latency_ms);
    }
}

/// Cached X.509 certificate and CRL expiration metadata extracted during [`ServerConfig::finalize`].
#[derive(Debug, Clone, Default)]
pub struct ServerPkiInfo {
    /// UNIX timestamp (seconds) when the server's leaf TLS certificate expires (`notAfter`).
    pub server_cert_valid_until_unix: Option<i64>,
    /// UNIX timestamp (seconds) of the earliest `nextUpdate` across configured client CRLs.
    pub crl_next_update_unix: Option<i64>,
    /// Total number of revoked certificate serials across configured client CRLs.
    pub crl_revoked_certs_count: usize,
}

// ============================================================================
//  Supporting Structures
// ============================================================================

/// Parameters for the StaticFiles service.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct StaticFilesParams {
    /// The root directory to serve files from.
    pub root: String,
    /// If true, requests to missing files will fallback to serving index.html (useful for SPAs).
    #[serde(default)]
    pub fallback_to_index: bool,
}

/// A single reverse-proxy route definition from the TOML config.
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// The upstream backend addresses (e.g. `["127.0.0.1:8080", "127.0.0.1:8081"]`).
    /// Can be omitted or empty (`[]`) when `backend_type = "admin"` or `"aggregate"`.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// The load balancing strategy to use for this route.
    #[serde(default)]
    pub strategy: LbStrategy,
    /// How many seconds a node stays dead after a connection failure. Defaults to 10.
    pub cooldown_seconds: Option<u64>,
    /// Maximum number of automatic retries on another node. Defaults to 2.
    pub max_retries: Option<usize>,
    /// Number of consecutive upstream 502/503/504 outlier responses before opening the circuit breaker. Defaults to 3.
    pub failure_threshold: Option<usize>,
    /// Maximum request body size (in bytes) buffered in RAM for automatic retries.
    /// Payloads exceeding this threshold stream directly without retry buffering. Defaults to 65536 (64 KiB).
    pub max_retry_buffer_bytes: Option<usize>,
    /// Interval in seconds for actively polling the /health endpoint of upstreams. Defaults to 0 (disabled).
    pub active_health_check_interval: Option<u64>,
    /// The type of backend this route proxies to (`rest`, `grpc_passthrough`, `grpc_transcoding`, `admin`, or `aggregate`). Defaults to `rest`.
    #[serde(default)]
    pub backend_type: RouteBackendType,
    /// Sub-requests for fan-out aggregation when `backend_type = "aggregate"`.
    #[serde(default)]
    pub targets: Vec<AggregateTargetConfig>,
    /// How incoming `POST` bodies are distributed across fan-out targets (`keyed` or `broadcast`).
    /// Defaults to `keyed` (fail-closed: each target only receives `body[target.key]`).
    #[serde(default)]
    pub payload_mode: AggregatePayloadMode,
    /// Whether raw upstream error response bodies may be reflected to clients on `aggregate` routes.
    /// Defaults to `false` (only sanitized HTTP reason phrases are returned; details go to server logs).
    #[serde(default)]
    pub expose_upstream_errors: bool,
    /// Optional overall deadline in milliseconds for completing an `aggregate` route fan-out.
    /// When exceeded, unfinished optional targets degrade to `504` in `_errors`; unfinished
    /// required targets abort the route with `504 Gateway Timeout`.
    pub deadline_ms: Option<u64>,
    /// Maximum incoming request body size in bytes buffered in RAM for buffered-only routes
    /// (`grpc_transcoding` and `aggregate`). Defaults to 4 MiB.
    pub max_request_bytes: Option<usize>,
    /// Maximum response bytes buffered in RAM for `grpc_transcoding` routes or cumulatively
    /// across all sub-targets of an `aggregate` route. Defaults to 4 MiB.
    pub max_response_bytes: Option<usize>,
    /// Strip client-supplied `Authorization` header before forwarding to upstream (default: `true`).
    /// Note that `[Server.RouterParams].jwt` always overrides `Authorization` if configured.
    pub strip_authorization: Option<bool>,
    /// Explicit opt-in to forward the client's `Authorization` header to upstream (default: `false`).
    pub forward_authorization: Option<bool>,
    /// Strip the entire client `Cookie` header before forwarding to upstream (default: `true` unless
    /// `strip_cookie_names` is non-empty or `"cookie"` is listed in `forward_headers`).
    pub strip_cookies: Option<bool>,
    /// Specific cookie names to strip from incoming `Cookie` headers while keeping other cookies
    /// (implies `strip_cookies = false` if `strip_cookies` is omitted).
    #[serde(default)]
    pub strip_cookie_names: Vec<String>,
    /// Optional explicit allowlist of client header names forwarded to sensitive upstreams
    /// (e.g. `["content-type", "accept", "x-request-id"]`). Case-insensitive.
    /// Hop-by-hop and identity-spoofing headers are always stripped; essential HTTP/gRPC wire
    /// framing headers and Praeco-injected headers remain preserved.
    #[serde(default)]
    pub forward_headers: Option<Vec<String>>,
    /// Whether `PUT` and `DELETE` requests are treated as idempotent for automatic failover retries
    /// on REST routes (per RFC 9110). Defaults to `true`. Set to `false` for non-idempotent upstreams.
    #[serde(default)]
    pub retry_put_delete: Option<bool>,
    /// Registered [`ServiceRegistry`](crate::ServiceRegistry) handler name when `backend_type = "web"`.
    #[serde(default)]
    pub handler: Option<String>,
    /// Whether to strip the matched route prefix before forwarding to `web` or `static_files`
    /// (defaults to `false` for `"web"`, `true` for `"static_files"`).
    #[serde(default)]
    pub strip_prefix: Option<bool>,
    /// Root directory for `backend_type = "static_files"`.
    #[serde(default)]
    pub root_dir: Option<String>,
    /// Whether unmatched files in `backend_type = "static_files"` fall back to `index_file` (default: `false`).
    #[serde(default)]
    pub spa_fallback: bool,
    /// Index filename served for directory / SPA fallback requests on `static_files` (default: `"index.html"`).
    #[serde(default)]
    pub index_file: Option<String>,
    /// Target URI or path for `backend_type = "redirect"`.
    #[serde(default)]
    pub redirect_target: Option<String>,
    /// HTTP redirect status code (`301`, `302`, `307`, or `308`, default: `308`) for `backend_type = "redirect"`.
    #[serde(default)]
    pub redirect_status: Option<u16>,
    /// Whether `backend_type = "redirect"` preserves the incoming path suffix and query string (default: `false`).
    #[serde(default)]
    pub preserve_path: bool,
    /// HTTP status code (`100..=599`, default: `200`) for `backend_type = "mock"`.
    #[serde(default)]
    pub mock_status: Option<u16>,
    /// `Content-Type` header for `backend_type = "mock"` (default: `"application/json"`).
    #[serde(default)]
    pub mock_content_type: Option<String>,
    /// Inline response body string for `backend_type = "mock"` (mutually exclusive with `mock_body_file`).
    #[serde(default)]
    pub mock_body: Option<String>,
    /// Path to a static response file loaded at finalize time for `backend_type = "mock"`
    /// (mutually exclusive with `mock_body`).
    #[serde(default)]
    pub mock_body_file: Option<String>,
}

/// Default maximum request body size buffered in RAM for `grpc_transcoding` and `aggregate` routes (4 MiB).
pub const DEFAULT_MAX_BUFFERED_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum response size buffered in RAM for `grpc_transcoding` and `aggregate` routes (4 MiB).
pub const DEFAULT_MAX_AGGREGATE_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Controls how incoming `POST` request bodies are distributed across fan-out targets
/// on an `aggregate` route.
#[derive(Debug, Deserialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AggregatePayloadMode {
    /// Each target receives strictly `body[target.key]`. Targets whose key is absent
    /// receive `{}` (never sibling target payloads), and unknown top-level keys are
    /// rejected with `400 Bad Request`.
    #[default]
    Keyed,
    /// Every target receives the full incoming request body unchanged.
    Broadcast,
}

/// Configuration for a single fan-out target within an `aggregate` route.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AggregateTargetConfig {
    /// JSON key under which this target's response is placed in the aggregated object.
    pub key: String,
    /// Backend protocol for this sub-request (`rest` or `grpc_transcoding`). Defaults to `rest`.
    #[serde(default)]
    pub backend_type: RouteBackendType,
    /// Upstream backend addresses for this target.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Target URI path (e.g. `"/v1/notifications"` for REST or `"/pkg.Service/Method"` for gRPC).
    pub path: String,
    /// Optional HTTP method override for REST sub-requests (gRPC transcoding always uses `POST`).
    pub method: Option<String>,
    /// Whether failure of this target aborts the entire aggregated request (default: `true`).
    /// When `false`, failures set `"<key>": null` and add an entry under `"_errors"`.
    #[serde(default = "default_true")]
    pub required: bool,
    /// Optional allowlist of client query parameter names forwarded to this target.
    /// When omitted (`None`), all client query params *not* already pinned in `path` are forwarded.
    /// When `Some([])`, no client query params are forwarded. Operator-pinned params in `path` always take precedence.
    #[serde(default)]
    pub forward_query: Option<Vec<String>>,
    /// Client credential header names explicitly permitted to be forwarded to this target
    /// (e.g. `["authorization"]` or `["cookie"]`). Case-insensitive. Defaults to `[]` (credentials stripped).
    #[serde(default)]
    pub forward_headers: Vec<String>,
    /// Optional per-target timeout in milliseconds (overrides router `request_timeout_seconds` for this target).
    pub timeout_ms: Option<u64>,
    /// Load balancing strategy for this target's upstreams.
    #[serde(default)]
    pub strategy: LbStrategy,
    /// How many seconds a node stays dead after a connection failure. Defaults to 10.
    pub cooldown_seconds: Option<u64>,
    /// Maximum number of automatic retries on another node. Defaults to 2.
    pub max_retries: Option<usize>,
    /// Number of consecutive upstream 502/503/504 outlier responses before opening the circuit breaker. Defaults to 3.
    pub failure_threshold: Option<usize>,
    /// Maximum request body size (in bytes) buffered in RAM for automatic retries. Defaults to 65536.
    pub max_retry_buffer_bytes: Option<usize>,
    /// Interval in seconds for actively polling the health endpoint of upstreams. Defaults to 0 (disabled).
    pub active_health_check_interval: Option<u64>,
}

/// The type of backend service being routed to.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RouteBackendType {
    /// Standard HTTP/REST backend (default).
    #[default]
    Rest,
    /// Native gRPC transparent proxying. HTTP/2 is forced to the backend.
    GrpcPassthrough,
    /// gRPC backend with automatic JSON-to-Protobuf transcoding.
    #[serde(alias = "grpc")]
    GrpcTranscoding,
    /// Internal Praeco Admin & Telemetry handler (`status`, `upstreams`, `metrics`, `healthz`).
    #[serde(alias = "praeco_admin")]
    Admin,
    /// Parallel fan-out aggregator across multiple REST and gRPC-transcoding backends.
    #[serde(alias = "fanout")]
    Aggregate,
    /// In-process Rust handler or `WebRouter` registered in [`ServiceRegistry`](crate::ServiceRegistry).
    Web,
    /// Local static directory / SPA asset handler mounted as a route inside `RouterService`.
    #[serde(alias = "static")]
    StaticFiles,
    /// Edge HTTP redirect (`301` / `302` / `307` / `308`) answered directly without upstream calls.
    Redirect,
    /// Static in-memory mock / stub HTTP response (`backend_type = "mock"` / `"stub"`).
    #[serde(alias = "stub")]
    Mock,
}

impl RouteBackendType {
    /// Returns the canonical `Config.toml` identifier string for this backend type.
    #[inline]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Rest => "rest",
            Self::GrpcPassthrough => "grpc_passthrough",
            Self::GrpcTranscoding => "grpc_transcoding",
            Self::Admin => "admin",
            Self::Aggregate => "aggregate",
            Self::Web => "web",
            Self::StaticFiles => "static_files",
            Self::Redirect => "redirect",
            Self::Mock => "mock",
        }
    }

    /// Returns `true` for routes answered directly in-process without external upstream sockets.
    #[inline]
    pub const fn is_local_backend(&self) -> bool {
        matches!(
            self,
            Self::Admin | Self::Web | Self::StaticFiles | Self::Redirect | Self::Mock
        )
    }
}

/// A compiled fan-out sub-target within an aggregate [`ParsedRoute`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ParsedAggregateTarget {
    /// Output JSON field name (and optional input payload sub-key).
    pub key: String,
    /// Pre-serialized JSON object key prefix (`"\"<escaped_key>\":"`) for zero-copy response assembly.
    pub json_key_prefix: Bytes,
    /// Sub-request backend protocol (`Rest` or `GrpcTranscoding`).
    pub backend_type: RouteBackendType,
    /// Load-balanced upstream pool and circuit breaker for this sub-target.
    pub target: Arc<RouteTarget>,
    /// Parsed target path and optional query string (e.g. `"/pkg.Service/Method"` or `"/v1/items"`).
    pub target_uri: Uri,
    /// Pre-parsed query parameter names pinned in `target_uri` (operator precedence over client query).
    pub pinned_query_keys: HashSet<String>,
    /// Optional HTTP method override for REST sub-requests.
    pub method: Option<Method>,
    /// Whether failure of this sub-target aborts the whole aggregated response.
    pub required: bool,
    /// Optional allowlist of client query parameter names forwarded to this sub-target.
    pub forward_query: Option<HashSet<String>>,
    /// Lowercased client credential header names explicitly allowed to be forwarded to this sub-target.
    pub forward_headers: HashSet<String>,
    /// Optional per-target timeout in milliseconds.
    pub timeout_ms: Option<u64>,
}

/// Compiled per-route upstream header sanitization and credential policy (`S-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteHeaderPolicy {
    /// Strip client-supplied `Authorization` header unless `[Server.RouterParams].jwt` injects one.
    pub strip_authorization: bool,
    /// Strip the entire client `Cookie` header.
    pub strip_cookies: bool,
    /// Specific cookie names stripped from incoming `Cookie` headers when `strip_cookies` is `false`.
    /// Automatically includes `[Server.Layers.JWT].cookie_fallback` unless the route explicitly opts
    /// into forwarding all cookies (`strip_cookies = false` without `strip_cookie_names`, or
    /// `"cookie"` in `forward_headers`).
    pub strip_cookie_names: HashSet<String>,
    /// Optional explicit allowlist of lowercased client header names permitted through to the upstream.
    pub forward_headers: Option<HashSet<String>>,
    /// For `aggregate` routes: whether any sub-target explicitly opted into forwarding `authorization`
    /// via `sub_target.forward_headers`.
    pub preserve_authorization_for_subtargets: bool,
    /// For `aggregate` routes: whether any sub-target explicitly opted into forwarding `cookie`
    /// via `sub_target.forward_headers`.
    pub preserve_cookies_for_subtargets: bool,
}

impl Default for RouteHeaderPolicy {
    fn default() -> Self {
        Self {
            strip_authorization: true,
            strip_cookies: true,
            strip_cookie_names: HashSet::new(),
            forward_headers: None,
            preserve_authorization_for_subtargets: false,
            preserve_cookies_for_subtargets: false,
        }
    }
}

/// Validated in-process backend payload pre-compiled for local [`RouteBackendType`] routes.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ParsedLocalBackend {
    /// Route backed by a named handler in [`ServiceRegistry`](crate::ServiceRegistry).
    Web {
        handler: String,
        strip_prefix: bool,
    },
    /// Route backed by a local filesystem directory (`ServeDir` + optional SPA fallback).
    StaticFiles {
        root_dir: String,
        spa_fallback: bool,
        index_file: String,
        strip_prefix: bool,
    },
    /// Route returning an immediate HTTP redirect response (`301`/`302`/`307`/`308`).
    Redirect {
        status: StatusCode,
        target: String,
        static_location: Option<HeaderValue>,
        preserve_path: bool,
    },
    /// Route returning a preloaded static HTTP response body.
    Mock {
        status: StatusCode,
        content_type: HeaderValue,
        body: Bytes,
    },
}

/// A processed reverse-proxy route ready for use by the router.
///
/// Created from [`RouteConfig`] during [`ServerConfig::finalize`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ParsedRoute {
    /// The path prefix that triggers this route (e.g. `"/api"`).
    pub prefix: String,
    /// The load-balanced target composed of upstreams and a strategy.
    pub target: Arc<RouteTarget>,
    /// The type of backend (`rest`, `grpc`, `admin`, `aggregate`, `web`, `static_files`, `redirect`, or `mock`).
    pub backend_type: RouteBackendType,
    /// Fan-out sub-targets populated when `backend_type == RouteBackendType::Aggregate`.
    pub aggregate_targets: Vec<Arc<ParsedAggregateTarget>>,
    /// Payload distribution mode for `aggregate` routes (`Keyed` or `Broadcast`).
    pub aggregate_payload_mode: AggregatePayloadMode,
    /// Whether raw upstream error texts may be exposed to clients on `aggregate` routes.
    pub expose_upstream_errors: bool,
    /// Optional overall deadline in milliseconds for `aggregate` routes.
    pub aggregate_deadline_ms: Option<u64>,
    /// Maximum incoming request body size buffered in RAM for buffered-only routes.
    pub max_request_bytes: usize,
    /// Maximum cumulative response bytes buffered across all sub-targets of an `aggregate` route.
    pub max_response_bytes: usize,
    /// Compiled header & credential sanitization policy for upstream forwarding (`S-05`).
    pub header_policy: RouteHeaderPolicy,
    /// Whether `PUT` and `DELETE` requests are retried as idempotent on REST routes (default: `true`).
    pub retry_put_delete: bool,
    /// Validated configuration for local non-upstream route backends (`Web`, `StaticFiles`, `Redirect`, `Mock`).
    pub local_backend: Option<ParsedLocalBackend>,
}

impl ParsedRoute {
    /// Iterates over all active backend targets owned by this route without allocating.
    ///
    /// For regular single-target routes this yields one entry `(None, &self.backend_type, &self.target)`;
    /// for [`RouteBackendType::Aggregate`] routes it yields one entry
    /// `(Some(sub.key.as_str()), &sub.backend_type, &sub.target)` per configured sub-target.
    pub fn iter_targets(
        &self,
    ) -> impl Iterator<Item = (Option<&str>, &RouteBackendType, &Arc<RouteTarget>)> {
        let is_aggregate = self.backend_type == RouteBackendType::Aggregate;
        let single = (!is_aggregate).then_some((None, &self.backend_type, &self.target));
        let aggregate = is_aggregate
            .then(|| {
                self.aggregate_targets
                    .iter()
                    .map(|sub| (Some(sub.key.as_str()), &sub.backend_type, &sub.target))
            })
            .into_iter()
            .flatten();
        single.into_iter().chain(aggregate)
    }
}

// --- Middleware Layer Structures ---

/// Represents the various middleware layers that can be applied to a service.
///
/// Each variant corresponds to a string in the `[Layers].enabled` TOML list
/// and may carry configuration data extracted from sibling TOML sections.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MiddlewareLayer {
    /// Injects a Trace ID into requests for observability.
    TraceId,
    /// Tracks request/response timing.
    Timing,
    /// Counts the number of requests.
    Counter,
    /// Logs request and response details.
    Logger,
    /// Inspects request paths against allowed regex patterns.
    Inspection,
    /// Compresses response bodies.
    Compression,
    /// Decompresses request bodies (with max decompressed size limit in bytes).
    Decompression(usize),
    /// Limits the rate of incoming requests.
    RateLimiter(RateLimiter),
    /// Introduces a fixed delay (in microseconds) before processing requests.
    Delay(u64),
    /// Authenticates requests using JWT tokens (carries full config including public keys and cookie fallback).
    JwtAuth(JwtAuthConfig),
    /// Limits the number of concurrent requests.
    ConcurrencyLimit(ConcurrencyLimitConfig),
    /// Limits the maximum size of request payloads (in bytes).
    MaxPayload(usize),
    /// Adds an Alt-Svc header to the response.
    AltSvc,
    /// Adds CORS headers to responses and handles preflight requests.
    Cors(CorsConfig),
    /// Adds security headers to responses.
    SecurityHeaders(SecurityHeadersConfig),
    /// Enforces RFC 3986 path canonicalization and rejects traversal / illegal encodings.
    PathSanitizer,
    /// Enforces IPv4 / IPv6 CIDR allowlist and blocklist rules.
    IpFilter(IpFilterConfig),
    /// Enforces fail-closed path- and method-based Role-Based Access Control (RBAC).
    Rbac,
    /// Process-wide W-TinyLFU HTTP response cache with cancellation-safe Singleflight.
    Cache(Arc<CompiledCacheConfig>),
}

/// Rate limiter algorithm selection.
#[derive(Debug, Clone)]
pub enum RateLimiter {
    /// Fixed-window rate limiter.
    Simple(SimpleRateLimiterConfig),
    /// Token-bucket rate limiter.
    TokenBucket(TokenBucketRateLimiterConfig),
}

/// Container for the ordered list of enabled layers and their per-layer
/// configuration sections.
/// Optional configuration for the [`Logger`](MiddlewareLayer::Logger) middleware layer.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoggerConfig {
    /// Optional minimum log level for HTTP access logs emitted by `LoggerLayer`.
    /// When omitted (`None`), falls back to the server's `log_level` or the global log level.
    #[serde(default, alias = "log_level")]
    pub level: Option<LogLevel>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Layers {
    /// Ordered list of layer names. The order defines the middleware
    /// wrapping order (first entry = outermost layer).
    pub enabled: Vec<String>,
    /// Configuration for the [`MaxPayload`](MiddlewareLayer::MaxPayload) layer.
    #[serde(rename = "MaxPayload")]
    pub max_payload_config: Option<MaxPayloadConfig>,
    /// Configuration for the [`Decompression`](MiddlewareLayer::Decompression) layer.
    #[serde(rename = "Decompression")]
    pub decompression_config: Option<DecompressionConfig>,
    /// Configuration for the simple fixed-window rate limiter.
    #[serde(rename = "RateLimiter")]
    pub rate_limiter_config: Option<SimpleRateLimiterConfig>,
    /// Configuration for the token-bucket rate limiter.
    #[serde(rename = "TokenBucketRateLimiter")]
    pub token_bucket_config: Option<TokenBucketRateLimiterConfig>,
    /// Configuration for the [`Delay`](MiddlewareLayer::Delay) layer.
    #[serde(rename = "Delay")]
    pub delay_config: Option<DelayConfig>,
    /// Configuration for the [`JwtAuth`](MiddlewareLayer::JwtAuth) layer.
    #[serde(rename = "JWT")]
    pub jwt_config: Option<JwtAuthConfig>,
    /// Configuration for the [`ConcurrencyLimit`](MiddlewareLayer::ConcurrencyLimit) layer.
    #[serde(rename = "ConcurrencyLimit")]
    pub concurrency_limit_config: Option<ConcurrencyLimitConfig>,
    /// Configuration for the [`Cors`](MiddlewareLayer::Cors) layer.
    #[serde(rename = "Cors")]
    pub cors_config: Option<CorsConfig>,
    /// Configuration for the [`SecurityHeaders`](MiddlewareLayer::SecurityHeaders) layer.
    #[serde(rename = "SecurityHeaders")]
    pub security_headers_config: Option<SecurityHeadersConfig>,
    /// Configuration for the [`IpFilter`](MiddlewareLayer::IpFilter) layer.
    #[serde(rename = "IpFilter")]
    pub ip_filter_config: Option<IpFilterConfig>,
    /// Configuration for the [`Cache`](MiddlewareLayer::Cache) layer.
    #[serde(default, rename = "Cache", alias = "cache")]
    pub cache_config: Option<CacheLayerConfig>,
    /// Configuration for the [`Logger`](MiddlewareLayer::Logger) layer.
    #[serde(default, rename = "Logger", alias = "logger")]
    pub logger_config: Option<LoggerConfig>,
}

// --- Helper Structures for Configuration ---

/// Configuration for the maximum payload size enforcement layer.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct MaxPayloadConfig {
    /// Maximum allowed request body size in bytes.
    pub max_bytes: usize,
}

/// Configuration for the decompression layer's bomb protection.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DecompressionConfig {
    /// Maximum allowed size of the decompressed request body in bytes.
    pub max_decompressed_bytes: usize,
}

fn default_connect_timeout_seconds() -> u64 {
    5
}

fn default_request_timeout_seconds() -> u64 {
    30
}

fn default_idle_timeout_seconds() -> u64 {
    90
}

fn default_grpc_reflection_timeout_seconds() -> u64 {
    10
}

fn default_grpc_reflection_ttl_seconds() -> u64 {
    600
}

/// Parameters for the reverse-proxy router's upstream connections.
///
/// Controls how the router communicates with backend services (protocol,
/// TLS settings, authentication).
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RouterParams {
    /// Protocol for upstream connections (HTTP or HTTPS).
    #[serde(default)]
    pub protocol: Protocol,
    /// Authentication method for upstream connections.
    #[serde(default)]
    pub authentication: AuthenticationMethod,
    /// Path to the root CA certificate for verifying upstream TLS.
    pub ssl_root_certificate: Option<String>,
    /// Path to a JWT token file or bearer token for upstream authentication.
    pub jwt: Option<String>,
    /// Path to the client certificate for upstream mTLS.
    pub ssl_client_certificate: Option<String>,
    /// Path to the client private key for upstream mTLS.
    pub ssl_client_key: Option<String>,
    /// Connect timeout in seconds for upstream connections (default: 5).
    #[serde(default = "default_connect_timeout_seconds")]
    pub connect_timeout_seconds: u64,
    /// Request timeout in seconds for upstream response headers (default: 30).
    #[serde(default = "default_request_timeout_seconds")]
    pub request_timeout_seconds: u64,
    /// Pool idle connection timeout in seconds (default: 90).
    #[serde(default = "default_idle_timeout_seconds")]
    pub idle_timeout_seconds: u64,
    /// gRPC reflection schema fetch timeout in seconds (default: 10).
    #[serde(default = "default_grpc_reflection_timeout_seconds")]
    pub grpc_reflection_timeout_seconds: u64,
    /// gRPC reflection schema cache TTL in seconds (default: 600 / 10 mins).
    #[serde(default = "default_grpc_reflection_ttl_seconds")]
    pub grpc_reflection_ttl_seconds: u64,
}

impl Default for RouterParams {
    fn default() -> Self {
        Self {
            protocol: Protocol::default(),
            authentication: AuthenticationMethod::default(),
            ssl_root_certificate: None,
            jwt: None,
            ssl_client_certificate: None,
            ssl_client_key: None,
            connect_timeout_seconds: default_connect_timeout_seconds(),
            request_timeout_seconds: default_request_timeout_seconds(),
            idle_timeout_seconds: default_idle_timeout_seconds(),
            grpc_reflection_timeout_seconds: default_grpc_reflection_timeout_seconds(),
            grpc_reflection_ttl_seconds: default_grpc_reflection_ttl_seconds(),
        }
    }
}

impl std::fmt::Debug for RouterParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterParams")
            .field("protocol", &self.protocol)
            .field("authentication", &self.authentication)
            .field("ssl_root_certificate", &self.ssl_root_certificate)
            .field("jwt", &self.jwt.as_ref().map(|_| "<redacted>"))
            .field("ssl_client_certificate", &self.ssl_client_certificate)
            .field("ssl_client_key", &self.ssl_client_key)
            .field("connect_timeout_seconds", &self.connect_timeout_seconds)
            .field("request_timeout_seconds", &self.request_timeout_seconds)
            .field("idle_timeout_seconds", &self.idle_timeout_seconds)
            .field(
                "grpc_reflection_timeout_seconds",
                &self.grpc_reflection_timeout_seconds,
            )
            .field(
                "grpc_reflection_ttl_seconds",
                &self.grpc_reflection_ttl_seconds,
            )
            .finish()
    }
}

/// Behavior when the IdP dynamic claims webhook call fails or times out (`Q-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum WebhookFailurePolicy {
    /// Fail closed: reject the login/token request with `503 Service Unavailable` (default).
    #[default]
    Reject,
    /// Fail open: fall back to static roles/OIDs extracted from the client certificate.
    FallbackToCert,
}

/// Parameters for the Identity Provider (IdP) service.
///
/// Controls how the IdP issues tokens and manages sessions.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct IdpParams {
    /// Path to the Ed25519 private key used to sign issued JWTs.
    pub jwt_private_key: String,
    /// Expiration time for issued tokens in seconds (default: 900 / 15 mins).
    #[serde(default = "default_token_expiry")]
    pub token_expiry_seconds: u64,
    /// Time-to-live for QR code login sessions in seconds (default: 120).
    #[serde(default = "default_session_ttl")]
    pub session_ttl_seconds: u64,
    /// Name of the cookie to set for the issued JWT (default: "__Host-jwt").
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,
    /// Optional domain for the cookie to allow sharing across subdomains (e.g. ".example.com").
    pub cookie_domain: Option<String>,
    /// Default redirect path after successful login if no `redirect` param is present.
    #[serde(default = "default_redirect")]
    pub redirect_after_login: String,
    /// If true, displays the session ID on the web UI for testing purposes.
    pub debug_show_session_id: Option<bool>,
    /// The issuer claim (`iss`) for generated JWTs. (default: "praeco-idp")
    #[serde(default = "default_issuer")]
    pub issuer: String,
    /// Optional allowed audiences (`aud`). If requested by client, it must be in this list.
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
    /// Optional path to the Ed25519 public key. If provided, exposed at /.well-known/jwks.json.
    pub jwt_public_key: Option<String>,

    // --- Webhook Configuration ---

    /// Optional URL for dynamic claims resolution via HTTP webhook.
    /// If set, the IdP will POST to this URL to fetch current user roles.
    pub claims_webhook_url: Option<String>,
    /// Timeout for the webhook HTTP call in milliseconds (default: 3000).
    #[serde(default = "default_webhook_timeout")]
    pub claims_webhook_timeout_ms: u64,
    /// Behavior when the webhook call fails (`"reject"` or `"fallback_to_cert"`).
    #[serde(default)]
    pub on_webhook_failure: WebhookFailurePolicy,
    /// Path to client certificate PEM for mTLS authentication to the webhook endpoint.
    pub claims_webhook_client_cert: Option<String>,
    /// Path to client private key for mTLS authentication to the webhook endpoint.
    pub claims_webhook_client_key: Option<String>,
    /// Path to CA certificate for verifying the webhook endpoint's server certificate.
    pub claims_webhook_ca_cert: Option<String>,
}

fn default_token_expiry() -> u64 { 900 }
fn default_session_ttl() -> u64 { 120 }
fn default_cookie_name() -> String { "__Host-jwt".to_string() }
fn default_redirect() -> String { "/".to_string() }
fn default_issuer() -> String { "praeco-idp".to_string() }
fn default_webhook_timeout() -> u64 { 3000 }

/// Validates RFC 6265 cookie name token syntax (RFC 7230 `tchar`: no CTLs, whitespace, or separators).
fn is_valid_rfc6265_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Validates RFC 6265 `Domain` attribute syntax (optional leading dot + DNS hostname or IP literal).
fn is_valid_cookie_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    if domain.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let host = domain.strip_prefix('.').unwrap_or(domain);
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validates `IdpParams.redirect_after_login`: must be a relative path starting with `/` (not `//`)
/// or an explicit `http://` / `https://` URL without control characters or backslashes (`S-07`).
fn is_valid_redirect_after_login(redirect: &str) -> bool {
    if redirect.is_empty() || redirect.chars().any(|c| c.is_control()) || redirect.contains('\\') {
        return false;
    }
    if redirect.starts_with('/') {
        return !redirect.starts_with("//");
    }
    let Ok(parsed) = url::Url::parse(redirect) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https") && parsed.has_host()
}

/// Validates IdP cookie attributes and `redirect_after_login` at startup (`S-07`).
pub(crate) fn validate_idp_cookie_and_redirect(
    params: &IdpParams,
    server_name: &str,
) -> Result<(), Error> {
    if !is_valid_rfc6265_cookie_name(&params.cookie_name) {
        return Err(Error::msg(format!(
            "Configuration error in Server '{}': IdpParams.cookie_name '{}' is not a valid RFC 6265 cookie token.",
            server_name, params.cookie_name
        )));
    }
    if let Some(domain) = &params.cookie_domain
        && !is_valid_cookie_domain(domain)
    {
        return Err(Error::msg(format!(
            "Configuration error in Server '{}': IdpParams.cookie_domain '{}' is not a valid cookie domain or IP.",
            server_name, domain
        )));
    }
    if !is_valid_redirect_after_login(&params.redirect_after_login) {
        return Err(Error::msg(format!(
            "Configuration error in Server '{}': IdpParams.redirect_after_login '{}' must be a safe relative path starting with '/' (not '//') or an http(s) URL.",
            server_name, params.redirect_after_login
        )));
    }
    Ok(())
}


/// Default TLS stateful session resumption cache size for non-mTLS HTTPS listeners (`20,000`).
pub const DEFAULT_TLS_SESSION_CACHE_SIZE: usize = 20_000;
/// Default TLS stateful session resumption cache size for mTLS listeners without CRLs (`1,024`).
pub const DEFAULT_MTLS_TLS_SESSION_CACHE_SIZE: usize = 1024;

/// Server TLS certificate, key, and session resumption configuration (`[Server.server_certs]`).
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct ServerCertConfig {
    /// Path to the PEM-encoded server certificate chain.
    pub ssl_certificate: String,
    /// Path to the PEM-encoded server private key.
    pub ssl_certificate_key: String,
    /// Maximum entries in `rustls::server::ServerSessionMemoryCache` (`0` disables session
    /// resumption via `NoServerSessionStorage`). Defaults to `20000` for non-mTLS listeners,
    /// `1024` for mTLS listeners without CRLs, and `0` when `ssl_client_crl` is configured.
    #[serde(default)]
    pub session_cache_size: Option<usize>,
    /// Enable stateless TLS session tickets (`rustls::crypto::aws_lc_rs::Ticketer`, 12 h max
    /// lifetime). Defaults to `false`. Rejected at startup when paired with `ssl_client_crl`.
    #[serde(default)]
    pub session_tickets: bool,
}

fn default_strict_crl() -> bool {
    true
}

/// Client CA certificate configuration for mTLS.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ClientCertConfig {
    /// Path to the PEM-encoded client CA certificate.
    pub ssl_client_ca: String,
    /// Optional path to a PEM-encoded Certificate Revocation List.
    pub ssl_client_crl: Option<String>,
    /// Enforce strict CRL validation (reject expired/malformed/missing-nextUpdate CRLs
    /// and enforce `nextUpdate` expiration at TLS handshake time). Defaults to `true` (fail-closed).
    #[serde(default = "default_strict_crl")]
    pub strict_crl: bool,
}

/// Validates that all `[[Server.client_certs]]` entries supplying an `ssl_client_crl`
/// share the same `strict_crl` policy (`S2-08`).
///
/// `rustls::server::WebPkiClientVerifier` only supports verifier-wide
/// `enforce_revocation_expiration()`, so mixing `strict_crl = true` and
/// `strict_crl = false` across CRL-bearing entries would silently apply strict
/// enforcement to CAs marked permissive. Returns whether expiration enforcement
/// should be enabled.
pub(crate) fn ensure_uniform_crl_strictness(
    server_name: &str,
    client_certs: &[ClientCertConfig],
) -> Result<bool, Error> {
    let mut seen_strict = false;
    let mut seen_permissive = false;
    for cfg in client_certs {
        if cfg.ssl_client_crl.is_some() {
            if cfg.strict_crl {
                seen_strict = true;
            } else {
                seen_permissive = true;
            }
        }
    }
    if seen_strict && seen_permissive {
        return Err(Error::msg(format!(
            "Configuration error in Server '{server_name}': mixing 'strict_crl = true' and 'strict_crl = false' across [[Server.client_certs]] entries with 'ssl_client_crl' is not supported because rustls applies CRL expiration enforcement uniformly across all CRLs. Use uniform 'strict_crl' values or split the CAs onto separate server instances."
        )));
    }
    Ok(seen_strict)
}

/// Configuration for client certificate forwarding.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ClientCertForwardingConfig {
    /// The HTTP header name used to forward the full URL-encoded client certificate.
    pub header_cert: Option<String>,
    /// The HTTP header name used to forward the client certificate's SAN (Subject Alternative Name).
    pub header_san: Option<String>,
    /// The HTTP header name used to forward the mapped user roles (e.g., 'x-user-roles').
    pub header_roles: Option<String>,
    /// The HTTP header name used to forward the client's IP address (e.g., 'x-forwarded-for').
    pub header_client_ip: Option<String>,
}

/// Keying strategy for rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKeyStrategy {
    /// Keys requests by authenticated identity (JWT sub or mTLS SAN), falling back to client IP.
    #[default]
    Identity,
    /// Keys requests strictly by client IP.
    Ip,
    /// Shared global rate limiter across the whole server route.
    Global,
}

fn default_max_entries() -> usize {
    10_000
}

fn default_ttl_seconds() -> u64 {
    300
}

fn default_trusted_proxy_hops() -> usize {
    1
}

fn default_load_shed() -> bool {
    true
}

/// Configuration for the simple fixed-window rate limiter.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SimpleRateLimiterConfig {
    /// Maximum number of requests per second.
    pub requests_per_second: u64,
    /// Keying strategy: "identity", "ip", or "global" (default: "identity").
    #[serde(default)]
    pub key_by: RateLimitKeyStrategy,
    /// Maximum number of tracking entries in memory before pruning (default: 10,000).
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    /// Entry idle TTL in seconds before pruning (default: 300).
    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds: u64,
    /// Whether to trust `X-Forwarded-For` / `X-Real-IP` headers when socket IP is unspecified (default: false).
    #[serde(default)]
    pub trust_forwarded_headers: bool,
    /// Number of trusted reverse-proxy hops counted from the right of `X-Forwarded-For` (default: 1).
    /// Set to `0` to ignore `X-Forwarded-For` completely.
    #[serde(default = "default_trusted_proxy_hops")]
    pub trusted_proxy_hops: usize,
}

/// Configuration for the token-bucket rate limiter.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TokenBucketRateLimiterConfig {
    /// Maximum number of tokens the bucket can hold.
    pub max_capacity: usize,
    /// Number of tokens added per refill interval.
    pub refill: usize,
    /// Refill interval in microseconds.
    pub duration_micros: u64,
    /// Keying strategy: "identity", "ip", or "global" (default: "identity").
    #[serde(default)]
    pub key_by: RateLimitKeyStrategy,
    /// Maximum number of tracking entries in memory before pruning (default: 10,000).
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    /// Entry idle TTL in seconds before pruning (default: 300).
    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds: u64,
    /// Whether to trust `X-Forwarded-For` / `X-Real-IP` headers when socket IP is unspecified (default: false).
    #[serde(default)]
    pub trust_forwarded_headers: bool,
    /// Number of trusted reverse-proxy hops counted from the right of `X-Forwarded-For` (default: 1).
    /// Set to `0` to ignore `X-Forwarded-For` completely.
    #[serde(default = "default_trusted_proxy_hops")]
    pub trusted_proxy_hops: usize,
}

/// Configuration for the artificial delay layer.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DelayConfig {
    /// Delay duration in microseconds.
    pub delay_micros: u64,
}

fn default_require_jti() -> bool {
    true
}

fn default_max_token_lifetime_seconds() -> u64 {
    common::DEFAULT_MAX_JWT_LIFETIME_SECS
}

/// Configuration for the JWT authentication layer.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct JwtAuthConfig {
    /// List of file paths to PEM-encoded Ed25519 public keys.
    pub jwt_public_keys: Vec<String>,
    /// Optional cookie name to extract the JWT from if the Authorization header is missing.
    pub cookie_fallback: Option<String>,
    /// Optional redirect URL if authentication fails (useful for redirecting to the IdP).
    pub redirect_on_failure: Option<String>,
    /// The expected issuer (`iss`) to validate against. This is mandatory.
    pub expected_issuer: String,
    /// The expected audience (`aud`) to validate against. This is mandatory.
    pub expected_audience: String,
    /// Optional list of request paths (e.g. `["/api/Logout"]`) on which a valid JWT's `jti`
    /// is automatically added to the global [`JwtRevocationStore`](crate::middleware::JwtRevocationStore)
    /// while still forwarding the request to the upstream backend.
    #[serde(default)]
    pub revoke_on_paths: Vec<String>,
    /// Whether incoming JWTs must contain a non-empty `jti` claim (default: `true`).
    /// Enforcing `jti` ensures tokens can be revoked via the `jti` denylist.
    #[serde(default = "default_require_jti")]
    pub require_jti: bool,
    /// Maximum allowed remaining token lifetime (`exp - now`) in seconds (default: `2_592_000` / 30 days).
    /// Set to `0` to disable the upper lifetime bound.
    #[serde(default = "default_max_token_lifetime_seconds")]
    pub max_token_lifetime_seconds: u64,
    /// When `true`, requests without a token pass through unauthenticated (with `Guest` role)
    /// so downstream `RbacLayer` rules can allow public `["*"]` routes while rejecting invalid,
    /// expired, or revoked tokens with `401 Unauthorized` (default: `false`).
    #[serde(default)]
    pub optional: bool,
}

fn default_max_connections() -> usize {
    10_000
}

fn default_max_connections_per_ip() -> usize {
    100
}

/// Configuration for server connection limits (global and per-IP).
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionLimitsConfig {
    /// Maximum number of concurrent connections across the entire server instance (default: 10,000).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    /// Maximum number of concurrent connections from a single IP address (default: 100).
    #[serde(default = "default_max_connections_per_ip")]
    pub max_connections_per_ip: usize,
}

impl Default for ConnectionLimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: default_max_connections(),
            max_connections_per_ip: default_max_connections_per_ip(),
        }
    }
}

/// Configuration for the concurrency limit layer.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ConcurrencyLimitConfig {
    /// Maximum number of in-flight requests.
    pub max_concurrent_requests: usize,
    /// Whether to fail fast (503 Service Unavailable) when at capacity (default: true).
    #[serde(default = "default_load_shed")]
    pub load_shed: bool,
    /// Optional queue timeout in milliseconds if load_shed is false.
    pub queue_timeout_ms: Option<u64>,
}

/// Configuration for the CORS layer.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    /// List of allowed origins. Use `["*"]` to allow all.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// List of allowed HTTP methods.
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// List of allowed HTTP headers.
    #[serde(default)]
    pub allowed_headers: Vec<String>,
    /// Whether credentials (cookies, auth headers) are allowed.
    #[serde(default)]
    pub allow_credentials: bool,
}

/// Configuration for the SecurityHeaders layer.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SecurityHeadersConfig {
    #[serde(default = "default_content_security_policy")]
    pub content_security_policy: String,
    #[serde(default = "default_strict_transport_security")]
    pub strict_transport_security: String,
    #[serde(default = "default_x_content_type_options")]
    pub x_content_type_options: String,
    #[serde(default = "default_x_frame_options")]
    pub x_frame_options: String,
    #[serde(default = "default_referrer_policy")]
    pub referrer_policy: String,
    /// When `true`, security headers already supplied by the upstream response (such as dynamic
    /// per-request nonce `Content-Security-Policy` or `X-Frame-Options: SAMEORIGIN` from full web
    /// applications) are preserved, while any missing headers — and all gateway-generated error
    /// responses — still receive Praeco's configured defaults. Defaults to `false`.
    #[serde(default)]
    pub preserve_upstream: bool,
}

/// Configuration for the IP allowlist / blocklist (`IpFilter`) middleware layer.
///
/// Evaluates `deny_cidrs` first (explicit blocklist) and `allow_cidrs` second
/// (when non-empty, only IPs matching at least one allowed CIDR are permitted).
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct IpFilterConfig {
    /// Optional list of allowed IPv4/IPv6 CIDR blocks or single IPs
    /// (e.g. `["10.0.0.0/8", "192.168.1.0/24", "127.0.0.1/32", "::1/128"]`).
    /// If empty, all IPs not matching `deny_cidrs` are permitted.
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    /// Optional list of blocked IPv4/IPv6 CIDR blocks or single IPs
    /// (e.g. `["10.99.0.0/16", "203.0.113.0/24"]`).
    /// Evaluated before `allow_cidrs` (`deny` takes precedence over `allow`).
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
    /// Whether to trust `X-Forwarded-For` / `X-Real-IP` headers when the
    /// underlying socket IP is unspecified (`0.0.0.0` / `::`) (default: `false`).
    #[serde(default)]
    pub trust_forwarded_headers: bool,
    /// Number of trusted reverse-proxy hops counted from the right of `X-Forwarded-For` (default: 1).
    /// Set to `0` to ignore `X-Forwarded-For` completely.
    #[serde(default = "default_trusted_proxy_hops")]
    pub trusted_proxy_hops: usize,
}

impl Default for IpFilterConfig {
    fn default() -> Self {
        Self {
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            trust_forwarded_headers: false,
            trusted_proxy_hops: default_trusted_proxy_hops(),
        }
    }
}

fn default_cache_max_bytes() -> u64 {
    256 * 1024 * 1024
}

fn default_cache_ttl_seconds() -> u64 {
    60
}

fn default_cache_max_entry_bytes() -> usize {
    1024 * 1024
}

fn default_cache_max_request_body_bytes() -> usize {
    64 * 1024
}

fn default_l2_key_prefix() -> String {
    "praeco".to_string()
}

fn default_l2_read_timeout_ms() -> u64 {
    10
}

fn default_l2_write_timeout_ms() -> u64 {
    50
}

fn default_l2_connect_timeout_ms() -> u64 {
    500
}

fn default_l2_l1_max_ttl_seconds() -> u64 {
    15
}

fn default_l2_write_queue_capacity() -> usize {
    256
}

fn default_l2_max_write_queue_bytes() -> usize {
    32 * 1024 * 1024
}

fn default_l2_write_batch_size() -> usize {
    32
}

fn default_l2_write_batch_max_bytes() -> usize {
    512 * 1024
}

fn default_l2_write_flush_ms() -> u64 {
    3
}

fn default_l2_compress_min_bytes() -> usize {
    1024
}

fn default_l2_cb_failure_threshold() -> u32 {
    5
}

fn default_l2_cb_open_seconds() -> u64 {
    10
}

/// Optional Dragonfly/Redis L2 response cache configuration (`[cache.l2]`).
///
/// Requires compiling `praeco-rs` with the `cache-l2-dragonfly` Cargo feature when `enabled = true`.
#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct L2CacheConfig {
    /// Whether the distributed L2 cache backend is enabled (default: `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Dragonfly/Redis connection URL (`redis://` or `rediss://`, without inline password).
    #[serde(default)]
    pub url: String,
    /// Environment variable name holding the Dragonfly/Redis authentication password.
    pub password_env: Option<String>,
    /// File path containing the Dragonfly/Redis authentication password.
    pub password_file: Option<String>,
    /// Optional CA certificate PEM path for verifying Dragonfly TLS (`rediss://`).
    pub tls_ca_file: Option<String>,
    /// Optional client certificate PEM path for mutual TLS to Dragonfly.
    pub tls_cert_file: Option<String>,
    /// Optional client private key PEM path for mutual TLS to Dragonfly.
    pub tls_key_file: Option<String>,
    /// Key namespace prefix in Dragonfly (default: `"praeco"`).
    #[serde(default = "default_l2_key_prefix")]
    pub key_prefix: String,
    /// Hard read timeout in milliseconds for L2 `GET` pipelines (default: `10`).
    #[serde(default = "default_l2_read_timeout_ms")]
    pub read_timeout_ms: u64,
    /// Hard write timeout in milliseconds for L2 `SET` pipelines (default: `50`).
    #[serde(default = "default_l2_write_timeout_ms")]
    pub write_timeout_ms: u64,
    /// Connection establishment timeout in milliseconds (default: `500`).
    #[serde(default = "default_l2_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Upper cap in seconds for L1 backfill TTLs fetched from L2 (default: `15`).
    #[serde(default = "default_l2_l1_max_ttl_seconds")]
    pub l1_max_ttl_seconds: u64,
    /// Bounded mailbox capacity of the `L2WriterActor` (default: `256`).
    #[serde(default = "default_l2_write_queue_capacity")]
    pub write_queue_capacity: usize,
    /// Maximum total bytes queued in `L2WriterActor` before dropping writes (default: `32 MiB`).
    #[serde(default = "default_l2_max_write_queue_bytes")]
    pub max_write_queue_bytes: usize,
    /// Maximum number of writes flushed per Redis pipeline batch (default: `32`).
    #[serde(default = "default_l2_write_batch_size")]
    pub write_batch_size: usize,
    /// Maximum accumulated payload bytes flushed per Redis pipeline batch (default: `512 KiB`).
    #[serde(default = "default_l2_write_batch_max_bytes")]
    pub write_batch_max_bytes: usize,
    /// Maximum micro-batching delay in milliseconds before flushing pending writes (default: `3`).
    #[serde(default = "default_l2_write_flush_ms")]
    pub write_flush_ms: u64,
    /// Minimum body size in bytes before L2 payload compression applies (`0` disables compression, default: `1024`).
    #[serde(default = "default_l2_compress_min_bytes")]
    pub compress_min_bytes: usize,
    /// Consecutive L2 failures required to trip the fail-open circuit breaker (default: `5`).
    #[serde(default = "default_l2_cb_failure_threshold")]
    pub cb_failure_threshold: u32,
    /// Duration in seconds the L2 circuit breaker stays `Open` before `HalfOpen` probing (default: `10`).
    #[serde(default = "default_l2_cb_open_seconds")]
    pub cb_open_seconds: u64,
}

impl Default for L2CacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            password_env: None,
            password_file: None,
            tls_ca_file: None,
            tls_cert_file: None,
            tls_key_file: None,
            key_prefix: default_l2_key_prefix(),
            read_timeout_ms: default_l2_read_timeout_ms(),
            write_timeout_ms: default_l2_write_timeout_ms(),
            connect_timeout_ms: default_l2_connect_timeout_ms(),
            l1_max_ttl_seconds: default_l2_l1_max_ttl_seconds(),
            write_queue_capacity: default_l2_write_queue_capacity(),
            max_write_queue_bytes: default_l2_max_write_queue_bytes(),
            write_batch_size: default_l2_write_batch_size(),
            write_batch_max_bytes: default_l2_write_batch_max_bytes(),
            write_flush_ms: default_l2_write_flush_ms(),
            compress_min_bytes: default_l2_compress_min_bytes(),
            cb_failure_threshold: default_l2_cb_failure_threshold(),
            cb_open_seconds: default_l2_cb_open_seconds(),
        }
    }
}

impl std::fmt::Debug for L2CacheConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L2CacheConfig")
            .field("enabled", &self.enabled)
            .field("url", &self.redacted_url())
            .field("password_env", &self.password_env.as_ref().map(|_| "<set>"))
            .field("password_file", &self.password_file.as_ref().map(|_| "<set>"))
            .field("tls_ca_file", &self.tls_ca_file)
            .field("tls_cert_file", &self.tls_cert_file)
            .field("tls_key_file", &self.tls_key_file)
            .field("key_prefix", &self.key_prefix)
            .field("read_timeout_ms", &self.read_timeout_ms)
            .field("write_timeout_ms", &self.write_timeout_ms)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("l1_max_ttl_seconds", &self.l1_max_ttl_seconds)
            .field("write_queue_capacity", &self.write_queue_capacity)
            .field("max_write_queue_bytes", &self.max_write_queue_bytes)
            .field("write_batch_size", &self.write_batch_size)
            .field("write_batch_max_bytes", &self.write_batch_max_bytes)
            .field("write_flush_ms", &self.write_flush_ms)
            .field("compress_min_bytes", &self.compress_min_bytes)
            .field("cb_failure_threshold", &self.cb_failure_threshold)
            .field("cb_open_seconds", &self.cb_open_seconds)
            .finish()
    }
}

impl L2CacheConfig {
    /// Returns `url` stripped of userinfo, password, query parameters, and fragments
    /// so logs and `/status` outputs never expose credentials.
    pub fn redacted_url(&self) -> String {
        let trimmed = self.url.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let Ok(parsed) = url::Url::parse(trimmed) else {
            return "<invalid-url>".to_string();
        };
        let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
            return "<invalid-url>".to_string();
        };
        match parsed.port() {
            Some(port) => format!("{}://{}:{}{}", parsed.scheme(), host, port, parsed.path()),
            None => format!("{}://{}{}", parsed.scheme(), host, parsed.path()),
        }
    }

    /// Validates `[cache.l2]` endpoint, secret hygiene, TLS pairing, bounds, and Cargo feature gate.
    ///
    /// # Errors
    ///
    /// Returns an error if `url` embeds an inline password (even when `enabled = false`),
    /// if `url` is missing/invalid when enabled, if both `password_env` and `password_file`
    /// are configured, if TLS client cert/key are unpaired, if `key_prefix` is invalid, if
    /// any positive numeric bound is `0`, or if `enabled = true` without `cache-l2-dragonfly`.
    pub fn validate(&self) -> Result<(), Error> {
        let trimmed_url = self.url.trim();
        if !trimmed_url.is_empty()
            && let Ok(parsed) = url::Url::parse(trimmed_url)
            && parsed.password().is_some()
        {
            return Err(Error::msg(
                "Configuration error in [cache.l2]: inline password in 'url' is forbidden; use 'password_env' or 'password_file' instead.",
            ));
        }

        if !self.enabled {
            return Ok(());
        }

        if trimmed_url.is_empty() {
            return Err(Error::msg(
                "Configuration error in [cache.l2]: 'url' must not be empty when 'enabled = true'.",
            ));
        }
        let parsed = url::Url::parse(trimmed_url).map_err(|e| {
            Error::msg(format!(
                "Configuration error in [cache.l2]: invalid 'url': {e}."
            ))
        })?;
        if !matches!(parsed.scheme(), "redis" | "rediss") {
            return Err(Error::msg(format!(
                "Configuration error in [cache.l2]: 'url' scheme '{}' is unsupported; expected 'redis' or 'rediss'.",
                parsed.scheme()
            )));
        }
        if parsed.host_str().is_none_or(str::is_empty) {
            return Err(Error::msg(
                "Configuration error in [cache.l2]: 'url' must include a valid host.",
            ));
        }
        if parsed.password().is_some() {
            return Err(Error::msg(
                "Configuration error in [cache.l2]: inline password in 'url' is forbidden; use 'password_env' or 'password_file' instead.",
            ));
        }

        if self.password_env.is_some() && self.password_file.is_some() {
            return Err(Error::msg(
                "Configuration error in [cache.l2]: 'password_env' and 'password_file' are mutually exclusive.",
            ));
        }
        if self
            .password_env
            .as_deref()
            .is_some_and(|v| v.trim().is_empty())
        {
            return Err(Error::msg(
                "Configuration error in [cache.l2]: 'password_env' must not be empty.",
            ));
        }
        if self
            .password_file
            .as_deref()
            .is_some_and(|v| v.trim().is_empty())
        {
            return Err(Error::msg(
                "Configuration error in [cache.l2]: 'password_file' must not be empty.",
            ));
        }

        if self.tls_cert_file.is_some() != self.tls_key_file.is_some() {
            return Err(Error::msg(
                "Configuration error in [cache.l2]: 'tls_cert_file' and 'tls_key_file' must both be set for mTLS.",
            ));
        }
        for (field, val) in [
            ("tls_ca_file", &self.tls_ca_file),
            ("tls_cert_file", &self.tls_cert_file),
            ("tls_key_file", &self.tls_key_file),
        ] {
            if val.as_deref().is_some_and(|v| v.trim().is_empty()) {
                return Err(Error::msg(format!(
                    "Configuration error in [cache.l2]: '{field}' must not be empty."
                )));
            }
        }

        if self.key_prefix.is_empty()
            || !self
                .key_prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
        {
            return Err(Error::msg(
                "Configuration error in [cache.l2]: 'key_prefix' must be non-empty and contain only [A-Za-z0-9:_-].",
            ));
        }

        for (field, is_zero) in [
            ("read_timeout_ms", self.read_timeout_ms == 0),
            ("write_timeout_ms", self.write_timeout_ms == 0),
            ("connect_timeout_ms", self.connect_timeout_ms == 0),
            ("l1_max_ttl_seconds", self.l1_max_ttl_seconds == 0),
            ("write_queue_capacity", self.write_queue_capacity == 0),
            ("max_write_queue_bytes", self.max_write_queue_bytes == 0),
            ("write_batch_size", self.write_batch_size == 0),
            ("write_batch_max_bytes", self.write_batch_max_bytes == 0),
            ("write_flush_ms", self.write_flush_ms == 0),
            ("cb_failure_threshold", self.cb_failure_threshold == 0),
            ("cb_open_seconds", self.cb_open_seconds == 0),
        ] {
            if is_zero {
                return Err(Error::msg(format!(
                    "Configuration error in [cache.l2]: '{field}' must be greater than 0."
                )));
            }
        }

        #[cfg(not(feature = "cache-l2-dragonfly"))]
        {
            Err(Error::msg(
                "Configuration error in [cache.l2]: 'enabled = true' requires compiling praeco-rs with the 'cache-l2-dragonfly' Cargo feature.",
            ))
        }
        #[cfg(feature = "cache-l2-dragonfly")]
        {
            Ok(())
        }
    }
}

/// Process-wide configuration for the shared W-TinyLFU HTTP response cache (`[cache]`).
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct GlobalCacheConfig {
    /// Whether the process-wide HTTP response cache is active (default: `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Total RAM byte budget across all cached responses and all servers (default: 256 MiB).
    #[serde(default = "default_cache_max_bytes")]
    pub max_bytes: u64,
    /// Default TTL in seconds when a rule does not specify `ttl_seconds` (default: `60`).
    #[serde(default = "default_cache_ttl_seconds")]
    pub default_ttl_seconds: u64,
    /// Maximum response body size in bytes eligible for caching (default: 1 MiB).
    #[serde(default = "default_cache_max_entry_bytes")]
    pub max_entry_bytes: usize,
    /// Maximum request body size in bytes eligible for `POST` cache key hashing (default: 64 KiB).
    #[serde(default = "default_cache_max_request_body_bytes")]
    pub max_request_body_bytes: usize,
    /// Whether to honor `Cache-Control` / `Pragma` directives on requests and responses (default: `true`).
    #[serde(default = "default_true")]
    pub respect_cache_control: bool,
    /// Whether to attach `x-praeco-cache: HIT|MISS|COALESCED|BYPASS` and `age` headers (default: `false`).
    #[serde(default)]
    pub expose_cache_header: bool,
    /// Optional Dragonfly/Redis L2 cache tier configuration (`[cache.l2]`).
    #[serde(default)]
    pub l2: Option<L2CacheConfig>,
}

impl Default for GlobalCacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bytes: default_cache_max_bytes(),
            default_ttl_seconds: default_cache_ttl_seconds(),
            max_entry_bytes: default_cache_max_entry_bytes(),
            max_request_body_bytes: default_cache_max_request_body_bytes(),
            respect_cache_control: true,
            expose_cache_header: false,
            l2: None,
        }
    }
}

impl GlobalCacheConfig {
    /// Validates global cache sizing, TTL bounds, and optional `[cache.l2]` configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if `max_bytes`, `default_ttl_seconds`, `max_entry_bytes`, or
    /// `max_request_body_bytes` is `0`, if `max_entry_bytes > max_bytes`, or if `[cache.l2]`
    /// validation fails.
    pub fn validate(&self) -> Result<(), Error> {
        if self.max_bytes == 0 {
            return Err(Error::msg(
                "Configuration error in [cache]: 'max_bytes' must be greater than 0.",
            ));
        }
        if self.default_ttl_seconds == 0 {
            return Err(Error::msg(
                "Configuration error in [cache]: 'default_ttl_seconds' must be greater than 0.",
            ));
        }
        if self.max_entry_bytes == 0 {
            return Err(Error::msg(
                "Configuration error in [cache]: 'max_entry_bytes' must be greater than 0.",
            ));
        }
        if self.max_request_body_bytes == 0 {
            return Err(Error::msg(
                "Configuration error in [cache]: 'max_request_body_bytes' must be greater than 0.",
            ));
        }
        if (self.max_entry_bytes as u64) > self.max_bytes {
            return Err(Error::msg(format!(
                "Configuration error in [cache]: 'max_entry_bytes' ({}) must not exceed 'max_bytes' ({}).",
                self.max_entry_bytes, self.max_bytes
            )));
        }
        if let Some(ref l2) = self.l2 {
            l2.validate()?;
        }
        Ok(())
    }
}

/// Isolation scope for cached responses under `[Server.Layers.Cache.rules.*]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CacheScope {
    /// Shared across all authorized callers (default).
    #[default]
    Public,
    /// Isolated per sorted set of mapped [`UserRole`]s.
    PerRole,
    /// Isolated per authenticated subject (JWT `sub` or mTLS SAN); unauthenticated callers bypass fail-safely.
    PerSubject,
}

/// Per-path caching rule under `[Server.Layers.Cache.rules."<pattern>"]`.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CacheRuleConfig {
    /// Optional TTL override in seconds for responses matching this rule.
    pub ttl_seconds: Option<u64>,
    /// Isolation scope (`"public"`, `"per_role"`, or `"per_subject"`, default: `"public"`).
    #[serde(default)]
    pub scope: CacheScope,
    /// Optional shared namespace allowing multiple `[[Server]]` instances to share cached entries.
    pub namespace: Option<String>,
    /// Optional request header names included in the cache key (case-insensitive).
    #[serde(default)]
    pub vary_headers: Vec<String>,
    /// Optional per-rule maximum cacheable body size in bytes (bounded by global `max_entry_bytes`).
    pub max_entry_bytes: Option<usize>,
    /// Optional per-rule maximum request body size in bytes for `POST` cache key hashing (bounded by global `max_request_body_bytes`).
    pub max_request_body_bytes: Option<usize>,
    /// Optional per-rule override for `Cache-Control` / `Pragma` handling.
    pub respect_cache_control: Option<bool>,
    /// Optional per-rule override for `x-praeco-cache` response header emission.
    pub expose_cache_header: Option<bool>,
    /// Optional per-rule override enabling/disabling L2 storage (default: `true` for `public`, `false` for `per_role`/`per_subject`).
    pub l2: Option<bool>,
}

/// Per-server configuration for the `"Cache"` middleware layer (`[Server.Layers.Cache]`).
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CacheLayerConfig {
    /// Optional default shared namespace for all rules on this server (defaults to the server name).
    pub namespace: Option<String>,
    /// Opt-in caching rules keyed by `"/exact"`, `"/prefix*"`, `"GET /..."`, `"HEAD /..."`, or exact `"POST /path"`.
    #[serde(default)]
    pub rules: HashMap<String, CacheRuleConfig>,
    /// Declarative mutation invalidation rules mapping `"POST /path"`, `"PUT /..."`, `"PATCH /..."`,
    /// `"DELETE /..."` (or unprefixed `"/path"` / `"/prefix*"` matching mutating methods) to target namespaces.
    #[serde(default)]
    pub invalidations: HashMap<String, Vec<String>>,
}

/// Pre-compiled per-path cache rule ready for runtime lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompiledCacheRule {
    pub ttl_seconds: Option<u64>,
    pub scope: CacheScope,
    pub namespace: Option<String>,
    pub(crate) namespace_arc: Option<Arc<str>>,
    pub vary_headers: Vec<String>,
    pub(crate) vary_headers_arc: SmallVec<[Arc<str>; 2]>,
    pub max_entry_bytes: Option<usize>,
    pub max_request_body_bytes: Option<usize>,
    pub respect_cache_control: Option<bool>,
    pub expose_cache_header: Option<bool>,
    pub l2: Option<bool>,
}

impl CompiledCacheRule {
    /// Returns whether responses matching this rule may be read from and written to the L2 tier.
    ///
    /// Enforces a Zero-Trust default: only [`CacheScope::Public`] allows L2 unless explicitly
    /// overridden via `l2 = true` or `l2 = false`.
    #[inline]
    pub fn allows_l2(&self) -> bool {
        self.l2.unwrap_or(matches!(self.scope, CacheScope::Public))
    }
}

/// Pre-compiled `[Server.Layers.Cache]` rule and mutation invalidation tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompiledCacheConfig {
    pub default_namespace: Option<String>,
    pub(crate) default_namespace_arc: Option<Arc<str>>,
    pub exact: HashMap<String, CompiledCacheRule>,
    pub prefix: Vec<(String, CompiledCacheRule)>,
    pub method_exact: HashMap<String, HashMap<String, CompiledCacheRule>>,
    pub method_prefix: HashMap<String, Vec<(String, CompiledCacheRule)>>,
    pub invalidation_exact: HashMap<String, Vec<String>>,
    pub invalidation_prefix: Vec<(String, Vec<String>)>,
    pub invalidation_method_exact: HashMap<String, HashMap<String, Vec<String>>>,
    pub invalidation_method_prefix: HashMap<String, Vec<(String, Vec<String>)>>,
}

impl CompiledCacheConfig {
    fn validate_path_pattern<'a>(pattern: &'a str, path_pattern: &'a str, label: &str) -> Result<&'a str, Error> {
        if !path_pattern.starts_with('/') {
            return Err(Error::msg(format!(
                "Invalid {label} pattern '{pattern}': path must start with '/'"
            )));
        }
        if path_pattern.contains(';')
            || path_pattern
                .as_bytes()
                .windows(3)
                .any(|w| w.eq_ignore_ascii_case(b"%3b"))
        {
            return Err(Error::msg(format!(
                "Invalid {label} pattern '{pattern}': matrix parameter ';' is not permitted"
            )));
        }
        if path_pattern[..path_pattern.len().saturating_sub(1)].contains('*') {
            return Err(Error::msg(format!(
                "Invalid {label} pattern '{pattern}': wildcard '*' is only permitted as a trailing suffix"
            )));
        }
        Ok(path_pattern)
    }

    fn parse_cache_key(pattern: &str) -> Result<(Option<String>, &str), Error> {
        if pattern.is_empty() {
            return Err(Error::msg("Invalid Cache pattern '': pattern must not be empty"));
        }

        let (method_opt, path_pattern) = if pattern.contains(char::is_whitespace) {
            let Some((method, rest)) = pattern.split_once(' ') else {
                return Err(Error::msg(format!(
                    "Invalid Cache pattern '{pattern}': expected 'METHOD /path'"
                )));
            };
            if rest.is_empty() || rest.contains(char::is_whitespace) {
                return Err(Error::msg(format!(
                    "Invalid Cache pattern '{pattern}': unexpected whitespace in path"
                )));
            }
            let upper = method.to_ascii_uppercase();
            if !matches!(upper.as_str(), "GET" | "HEAD" | "POST") {
                return Err(Error::msg(format!(
                    "Invalid Cache pattern '{pattern}': only GET, HEAD, and exact POST methods are supported for response caching"
                )));
            }
            if upper == "POST" && rest.ends_with('*') {
                return Err(Error::msg(format!(
                    "Invalid Cache pattern '{pattern}': wildcard '*' is not permitted on POST cache rules; specify an exact path (e.g. 'POST /pkg.Service/Method')"
                )));
            }
            (Some(upper), rest)
        } else {
            (None, pattern)
        };

        let validated = Self::validate_path_pattern(pattern, path_pattern, "Cache")?;
        Ok((method_opt, validated))
    }

    fn parse_invalidation_key(pattern: &str) -> Result<(Option<String>, &str), Error> {
        if pattern.is_empty() {
            return Err(Error::msg(
                "Invalid Cache invalidation pattern '': pattern must not be empty",
            ));
        }

        let (method_opt, path_pattern) = if pattern.contains(char::is_whitespace) {
            let Some((method, rest)) = pattern.split_once(' ') else {
                return Err(Error::msg(format!(
                    "Invalid Cache invalidation pattern '{pattern}': expected 'METHOD /path'"
                )));
            };
            if rest.is_empty() || rest.contains(char::is_whitespace) {
                return Err(Error::msg(format!(
                    "Invalid Cache invalidation pattern '{pattern}': unexpected whitespace in path"
                )));
            }
            let upper = method.to_ascii_uppercase();
            if !matches!(upper.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                return Err(Error::msg(format!(
                    "Invalid Cache invalidation pattern '{pattern}': only POST, PUT, PATCH, and DELETE methods may trigger invalidations"
                )));
            }
            (Some(upper), rest)
        } else {
            (None, pattern)
        };

        let validated = Self::validate_path_pattern(pattern, path_pattern, "Cache invalidation")?;
        Ok((method_opt, validated))
    }

    /// Compiles and validates `[Server.Layers.Cache]` rules and mutation invalidations.
    ///
    /// # Errors
    ///
    /// Returns an error if both `rules` and `invalidations` are empty, any pattern is invalid
    /// or uses a wildcard on `POST` caching, a `POST` cache rule conflicts with an invalidation
    /// rule, any TTL/size is `0`, any `namespace` or invalidation namespace list is blank/empty,
    /// or any `vary_headers` entry is not a valid HTTP header name.
    pub fn from_raw(raw: &CacheLayerConfig, server_name: &str) -> Result<Self, Error> {
        if raw.rules.is_empty() && raw.invalidations.is_empty() {
            return Err(Error::msg(format!(
                "Configuration error in Server '{server_name}': Layer 'Cache' is enabled, but both [Server.Layers.Cache.rules] and [Server.Layers.Cache.invalidations] are empty."
            )));
        }

        let default_namespace = match &raw.namespace {
            Some(ns) => {
                let trimmed = ns.trim();
                if trimmed.is_empty() {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{server_name}': [Server.Layers.Cache].namespace must not be empty."
                    )));
                }
                Some(trimmed.to_string())
            }
            None => None,
        };

        let mut exact = HashMap::new();
        let mut prefix = Vec::new();
        let mut method_exact: HashMap<String, HashMap<String, CompiledCacheRule>> = HashMap::new();
        let mut method_prefix: HashMap<String, Vec<(String, CompiledCacheRule)>> = HashMap::new();

        for (pattern, rule_cfg) in &raw.rules {
            let (method_opt, path_pattern) = Self::parse_cache_key(pattern)?;

            if rule_cfg.ttl_seconds == Some(0) {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{server_name}': Cache rule '{pattern}' ttl_seconds must be greater than 0."
                )));
            }
            if rule_cfg.max_entry_bytes == Some(0) {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{server_name}': Cache rule '{pattern}' max_entry_bytes must be greater than 0."
                )));
            }
            if rule_cfg.max_request_body_bytes == Some(0) {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{server_name}': Cache rule '{pattern}' max_request_body_bytes must be greater than 0."
                )));
            }

            let rule_namespace = match &rule_cfg.namespace {
                Some(ns) => {
                    let trimmed = ns.trim();
                    if trimmed.is_empty() {
                        return Err(Error::msg(format!(
                            "Configuration error in Server '{server_name}': Cache rule '{pattern}' namespace must not be empty."
                        )));
                    }
                    Some(trimmed.to_string())
                }
                None => None,
            };

            let mut vary_headers = Vec::with_capacity(rule_cfg.vary_headers.len());
            for raw_h in &rule_cfg.vary_headers {
                let normalized = raw_h.trim().to_ascii_lowercase();
                if normalized.is_empty()
                    || hyper::header::HeaderName::from_bytes(normalized.as_bytes()).is_err()
                {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{server_name}': Cache rule '{pattern}' vary_headers contains invalid HTTP header name '{raw_h}'."
                    )));
                }
                vary_headers.push(normalized);
            }
            vary_headers.sort();
            vary_headers.dedup();

            let compiled = CompiledCacheRule {
                ttl_seconds: rule_cfg.ttl_seconds,
                scope: rule_cfg.scope,
                namespace_arc: rule_namespace.as_deref().map(Arc::from),
                namespace: rule_namespace,
                vary_headers_arc: vary_headers.iter().map(|s| Arc::from(s.as_str())).collect(),
                vary_headers,
                max_entry_bytes: rule_cfg.max_entry_bytes,
                max_request_body_bytes: rule_cfg.max_request_body_bytes,
                respect_cache_control: rule_cfg.respect_cache_control,
                expose_cache_header: rule_cfg.expose_cache_header,
                l2: rule_cfg.l2,
            };

            match (method_opt, path_pattern.ends_with('*')) {
                (Some(method), true) => {
                    let pfx = &path_pattern[..path_pattern.len() - 1];
                    method_prefix
                        .entry(method)
                        .or_default()
                        .push((pfx.to_string(), compiled));
                }
                (Some(method), false) => {
                    let normalized = CompiledRbac::normalize_exact_key(path_pattern).to_string();
                    method_exact
                        .entry(method)
                        .or_default()
                        .insert(normalized, compiled);
                }
                (None, true) => {
                    let pfx = &path_pattern[..path_pattern.len() - 1];
                    prefix.push((pfx.to_string(), compiled));
                }
                (None, false) => {
                    let normalized = CompiledRbac::normalize_exact_key(path_pattern).to_string();
                    exact.insert(normalized, compiled);
                }
            }
        }

        prefix.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        for list in method_prefix.values_mut() {
            list.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        }

        let mut invalidation_exact = HashMap::new();
        let mut invalidation_prefix = Vec::new();
        let mut invalidation_method_exact: HashMap<String, HashMap<String, Vec<String>>> =
            HashMap::new();
        let mut invalidation_method_prefix: HashMap<String, Vec<(String, Vec<String>)>> =
            HashMap::new();

        for (pattern, raw_namespaces) in &raw.invalidations {
            let (method_opt, path_pattern) = Self::parse_invalidation_key(pattern)?;
            if raw_namespaces.is_empty() {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{server_name}': Cache invalidation rule '{pattern}' must specify at least one target namespace."
                )));
            }
            let mut namespaces = Vec::with_capacity(raw_namespaces.len());
            for ns in raw_namespaces {
                let trimmed = ns.trim();
                if trimmed.is_empty() {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{server_name}': Cache invalidation rule '{pattern}' contains an empty namespace name."
                    )));
                }
                namespaces.push(trimmed.to_string());
            }
            namespaces.sort();
            namespaces.dedup();

            match (method_opt, path_pattern.ends_with('*')) {
                (Some(method), true) => {
                    let pfx = &path_pattern[..path_pattern.len() - 1];
                    invalidation_method_prefix
                        .entry(method)
                        .or_default()
                        .push((pfx.to_string(), namespaces));
                }
                (Some(method), false) => {
                    let normalized = CompiledRbac::normalize_exact_key(path_pattern).to_string();
                    invalidation_method_exact
                        .entry(method)
                        .or_default()
                        .insert(normalized, namespaces);
                }
                (None, true) => {
                    let pfx = &path_pattern[..path_pattern.len() - 1];
                    invalidation_prefix.push((pfx.to_string(), namespaces));
                }
                (None, false) => {
                    let normalized = CompiledRbac::normalize_exact_key(path_pattern).to_string();
                    invalidation_exact.insert(normalized, namespaces);
                }
            }
        }

        invalidation_prefix.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        for list in invalidation_method_prefix.values_mut() {
            list.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        }

        let compiled = Self {
            default_namespace_arc: default_namespace.as_deref().map(Arc::from),
            default_namespace,
            exact,
            prefix,
            method_exact,
            method_prefix,
            invalidation_exact,
            invalidation_prefix,
            invalidation_method_exact,
            invalidation_method_prefix,
        };

        if let Some(post_rules) = compiled.method_exact.get("POST") {
            for post_path in post_rules.keys() {
                if compiled.match_invalidations("POST", post_path).is_some() {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{server_name}': 'POST {post_path}' matches both [Server.Layers.Cache.rules] and [Server.Layers.Cache.invalidations]."
                    )));
                }
            }
        }

        Ok(compiled)
    }

    /// Matches an HTTP `(method, path)` pair against compiled cache rules.
    ///
    /// - `"POST"` requests match **exclusively** exact `"POST /path"` rules (`self.method_exact`);
    ///   unprefixed rules (`"/..."` or `"/prefix*"`) never match `POST`.
    /// - `"GET"` and `"HEAD"` requests match using exact-first (`method_exact` -> `exact`), then
    ///   longest-prefix-wins (`method_prefix` vs `prefix`).
    pub fn match_request<'a>(&'a self, method: &str, path: &str) -> Option<&'a CompiledCacheRule> {
        let exact_key = CompiledRbac::normalize_exact_key(path);
        if method == "POST" {
            return self
                .method_exact
                .get("POST")
                .and_then(|method_map| method_map.get(exact_key));
        }
        if !matches!(method, "GET" | "HEAD") {
            return None;
        }

        if let Some(method_map) = self.method_exact.get(method)
            && let Some(rule) = method_map.get(exact_key)
        {
            return Some(rule);
        }
        if let Some(rule) = self.exact.get(exact_key) {
            return Some(rule);
        }

        let method_match = self.method_prefix.get(method).and_then(|prefixes| {
            prefixes
                .iter()
                .find(|(pfx, _)| path.starts_with(pfx))
                .map(|(pfx, rule)| (pfx.len(), rule))
        });
        let global_match = self
            .prefix
            .iter()
            .find(|(pfx, _)| path.starts_with(pfx))
            .map(|(pfx, rule)| (pfx.len(), rule));

        match (method_match, global_match) {
            (Some((m_len, m_rule)), Some((g_len, g_rule))) => {
                if m_len >= g_len {
                    Some(m_rule)
                } else {
                    Some(g_rule)
                }
            }
            (Some((_, m_rule)), None) => Some(m_rule),
            (None, Some((_, g_rule))) => Some(g_rule),
            (None, None) => None,
        }
    }

    /// Matches a mutating HTTP `(method, path)` pair against declarative invalidation rules.
    ///
    /// Only `"POST"`, `"PUT"`, `"PATCH"`, and `"DELETE"` requests can trigger invalidations.
    pub fn match_invalidations<'a>(&'a self, method: &str, path: &str) -> Option<&'a [String]> {
        if !matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
            return None;
        }
        let exact_key = CompiledRbac::normalize_exact_key(path);
        if let Some(method_map) = self.invalidation_method_exact.get(method)
            && let Some(namespaces) = method_map.get(exact_key)
        {
            return Some(namespaces.as_slice());
        }
        if let Some(namespaces) = self.invalidation_exact.get(exact_key) {
            return Some(namespaces.as_slice());
        }

        let method_match = self.invalidation_method_prefix.get(method).and_then(|prefixes| {
            prefixes
                .iter()
                .find(|(pfx, _)| path.starts_with(pfx))
                .map(|(pfx, ns)| (pfx.len(), ns.as_slice()))
        });
        let global_match = self
            .invalidation_prefix
            .iter()
            .find(|(pfx, _)| path.starts_with(pfx))
            .map(|(pfx, ns)| (pfx.len(), ns.as_slice()));

        match (method_match, global_match) {
            (Some((m_len, m_ns)), Some((g_len, g_ns))) => {
                if m_len >= g_len {
                    Some(m_ns)
                } else {
                    Some(g_ns)
                }
            }
            (Some((_, m_ns)), None) => Some(m_ns),
            (None, Some((_, g_ns))) => Some(g_ns),
            (None, None) => None,
        }
    }
}

fn default_content_security_policy() -> String {
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:".to_string()
}

fn default_strict_transport_security() -> String {
    "max-age=63072000; includeSubDomains; preload".to_string()
}

fn default_x_content_type_options() -> String {
    "nosniff".to_string()
}

fn default_x_frame_options() -> String {
    "DENY".to_string()
}

fn default_referrer_policy() -> String {
    "strict-origin-when-cross-origin".to_string()
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            content_security_policy: default_content_security_policy(),
            strict_transport_security: default_strict_transport_security(),
            x_content_type_options: default_x_content_type_options(),
            x_frame_options: default_x_frame_options(),
            referrer_policy: default_referrer_policy(),
            preserve_upstream: false,
        }
    }
}

/// Raw deserialized allowed-path rules (per HTTP method).
///
/// Each method maps a base path (e.g. `"/api"`) to a list of regex pattern
/// strings. These are compiled into [`CompiledAllowedPathes`] during
/// [`ServerConfig::finalize`].
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct AllowedPathes {
    /// Allowed GET path patterns.
    #[serde(rename = "GET")]
    pub get: Option<HashMap<String, Vec<String>>>,
    /// Allowed POST path patterns.
    #[serde(rename = "POST")]
    pub post: Option<HashMap<String, Vec<String>>>,
    /// Allowed PUT path patterns.
    #[serde(rename = "PUT")]
    pub put: Option<HashMap<String, Vec<String>>>,
    /// Allowed DELETE path patterns.
    #[serde(rename = "DELETE")]
    pub delete: Option<HashMap<String, Vec<String>>>,
    /// Allowed PATCH path patterns.
    #[serde(rename = "PATCH")]
    pub patch: Option<HashMap<String, Vec<String>>>,
    /// Allowed HEAD path patterns.
    #[serde(rename = "HEAD")]
    pub head: Option<HashMap<String, Vec<String>>>,
}

/// Pre-compiled regex patterns for path inspection for a specific HTTP method.
///
/// Supports exact path matching (fast `O(1)` HashMap lookup) and prefix matching
/// with longest-prefix-match-wins ordering.
#[derive(Debug, Clone, Default)]
pub struct MethodRules {
    /// Exact path matches: path -> regex list
    pub exact: HashMap<String, Vec<Regex>>,
    /// Prefix matches: (prefix, regex list) sorted by descending prefix length
    pub prefix: Vec<(String, Vec<Regex>)>,
}

impl MethodRules {
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefix.is_empty()
    }

    /// Checks if `full_path` matches any rule registered for `path`.
    /// 1. Exact match fast-path.
    /// 2. If no exact match, tries prefix matches in descending prefix length order.
    pub fn is_allowed(&self, path: &str, full_path: &str) -> bool {
        // 1. Exact match
        if let Some(rules) = self.exact.get(path) {
            return rules.iter().any(|re| re.is_match(full_path));
        }
        // 2. Prefix matches (longest first)
        for (pfx, rules) in &self.prefix {
            if path.starts_with(pfx)
                && rules.iter().any(|re| re.is_match(full_path)) {
                    return true;
                }
        }
        false
    }
}

/// Pre-compiled regex patterns for path inspection.
///
/// Created from [`AllowedPathes`] during [`ServerConfig::finalize`].
/// Used by the [`InspectionService`](crate::middleware::inspection::InspectionService)
/// at runtime for zero-allocation path matching.
#[derive(Debug, Clone, Default)]
pub struct CompiledAllowedPathes {
    /// Compiled regex rules for GET requests.
    pub get: MethodRules,
    /// Compiled regex rules for POST requests.
    pub post: MethodRules,
    /// Compiled regex rules for PUT requests.
    pub put: MethodRules,
    /// Compiled regex rules for DELETE requests.
    pub delete: MethodRules,
    /// Compiled regex rules for PATCH requests.
    pub patch: MethodRules,
    /// Compiled regex rules for HEAD requests.
    pub head: MethodRules,
}

/// Helper to provide `true` as the default value for `serde`.
fn default_true() -> bool {
    true
}

/// Default graceful connection drain timeout in seconds (`10`).
fn default_graceful_shutdown_timeout_seconds() -> u64 {
    10
}

// ============================================================================
//  Implementations
// ============================================================================

impl Config {
    /// Initializes the global configuration from a TOML file.
    ///
    /// This is the primary entry point for configuration loading. It performs:
    ///
    /// 1. **Read** the TOML file from `config_file`.
    /// 2. **Deserialize** into the `Config` struct hierarchy.
    /// 3. **Pre-compute** the OID base vector for fast certificate matching.
    /// 4. **Finalize** each [`ServerConfig`] (route parsing, regex compilation,
    ///    validation).
    /// 5. **Freeze** the config into the global [`OnceLock`].
    ///
    /// # Errors
    ///
    /// Loads and parses the configuration from disk, merges includes, parses OID,
    /// and finalizes all servers (including eagerly loading certificates/keys and validating layers).
    ///
    /// This method does NOT modify the global configuration singleton.
    /// Loads and validates configuration from disk without mutating the global singleton.
    pub fn load(config_file: &str) -> Result<Arc<Config>, Error> {
        Self::load_with_registry(config_file, None)
    }

    /// Loads and validates configuration from disk against an optional [`ServiceRegistry`](crate::ServiceRegistry)
    /// without mutating the global singleton (used at startup and during `SIGHUP` dry-runs).
    ///
    /// # Errors
    ///
    /// Returns an error if reading, TOML parsing, `ServiceRegistry` resolution, or any
    /// server finalization check fails.
    pub fn load_with_registry(
        config_file: &str,
        registry: Option<&crate::ServiceRegistry>,
    ) -> Result<Arc<Config>, Error> {
        // 1. Read the raw TOML string
        let toml_str = fs::read_to_string(config_file)
            .with_context(|| format!("Failed to read config file: {}", config_file))?;

        // 2. Deserialize into our Config struct
        let mut config: Config =
            toml::from_str(&toml_str).context("Failed to parse TOML configuration")?;

        if config.tokio_threads == Some(0) {
            return Err(Error::msg(
                "Configuration error: 'tokio_threads' must be >= 1.",
            ));
        }

        // 2.5 Process Includes
        let base_dir = std::path::Path::new(config_file)
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""));
        
        // Clone the list to avoid borrowing issues while mutating config
        let includes = config.includes.clone();
        for pattern in includes {
            let glob_pattern = if std::path::Path::new(&pattern).is_absolute() {
                pattern.clone()
            } else {
                base_dir.join(&pattern).to_string_lossy().to_string()
            };

            let paths = glob::glob(&glob_pattern)
                .with_context(|| format!("Invalid glob pattern: {}", glob_pattern))?;

            for path_res in paths {
                match path_res {
                    Ok(path) => {
                        let include_toml = fs::read_to_string(&path)
                            .with_context(|| format!("Failed to read included config file: {:?}", path))?;
                        
                        let value: toml::Value = toml::from_str(&include_toml)
                            .with_context(|| format!("Failed to parse included TOML configuration: {:?}", path))?;

                        if let toml::Value::Table(map) = &value {
                            for key in map.keys() {
                                if key != "Server" {
                                    tracing::warn!("Included file {:?} contains global key '{}' which will be ignored. Only [[Server]] blocks are merged.", path, key);
                                }
                            }
                        }

                        let fragment: Config = toml::from_str(&include_toml)
                            .with_context(|| format!("Failed to parse included TOML into Config struct: {:?}", path))?;
                        
                        config.servers.extend(fragment.servers);
                    }
                    Err(e) => {
                        tracing::error!("Error matching glob pattern: {:?}", e);
                    }
                }
            }
        }

        // 3. Pre-compute the OID Vector (Optimization for Hot Path)
        // We parse the dot-notation string (e.g. "1.2.840.113549") into u64 integers.
        // We use u64 to support UUID-based OIDs (arc 2.25).
        if let Some(ref oid_str) = config.pki_base_oid {
            config.parsed_pki_base_oid = Some(parse_pki_base_oid(oid_str)?);
        }

        if let Some(ref cache_cfg) = config.cache {
            cache_cfg.validate()?;
        }

        // 4. Finalize individual server settings (e.g. compile regexes, load certs, validate layers)
        for server in config.servers.iter_mut() {
            if server.log_level.is_none() {
                server.log_level = config.log_level;
            }
            server.finalize_with_registry(registry)?;
            if server.parsed_pki_base_oid.is_none() {
                server.parsed_pki_base_oid = config.parsed_pki_base_oid.clone();
            }
        }

        Ok(Arc::new(config))
    }

    /// Atomically updates the global configuration singleton.
    pub fn update_global(arc_config: Arc<Config>) {
        crate::middleware::cache::configure_global_response_cache(arc_config.cache.as_ref());
        crate::tls_conf::update_certified_key_index(&arc_config.servers);
        let mut has_per_server_overrides = false;
        for server in &arc_config.servers {
            let effective = server.effective_log_level();
            server.metrics.set_server_log_level(effective);
            if server.enabled && effective.is_some() {
                has_per_server_overrides = true;
            }
        }
        HAS_PER_SERVER_LOG_LEVEL_OVERRIDES.store(
            has_per_server_overrides,
            std::sync::atomic::Ordering::Release,
        );
        if let Some(existing) = CONFIG.get() {
            existing.store(arc_config);
        } else if CONFIG.set(ArcSwap::new(arc_config)).is_err() {
            tracing::warn!("Config::update_global called concurrently during init.");
        }
    }

    /// Initializes the global configuration singleton from disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, TOML parsing fails, or
    /// any server's [`finalize`](ServerConfig::finalize) step detects invalid
    /// configuration.
    pub fn init(config_file: &str) -> Result<Arc<Config>, Error> {
        Self::init_with_registry(config_file, None)
    }

    /// Initializes the global configuration singleton from disk, validating `Web`
    /// servers and routes against `registry`.
    ///
    /// # Errors
    ///
    /// Returns an error if loading or finalizing against `registry` fails.
    pub fn init_with_registry(
        config_file: &str,
        registry: Option<&crate::ServiceRegistry>,
    ) -> Result<Arc<Config>, Error> {
        let arc_config = Self::load_with_registry(config_file, registry)?;
        Self::update_global(arc_config.clone());
        Ok(arc_config)
    }

    /// Returns whether ANSI stdout logging is enabled (`true` when `log_stdout` is omitted).
    #[inline]
    pub fn log_stdout_enabled(&self) -> bool {
        self.log_stdout.unwrap_or(true)
    }

    /// Returns a cloned `Arc<Config>` from the global configuration singleton if initialized.
    pub fn try_global() -> Option<Arc<Config>> {
        CONFIG.get().map(|c| c.load_full())
    }

    /// Returns a cloned `Arc<Config>` from the global configuration singleton.
    ///
    /// Prefer [`Config::try_global`] in new code.
    ///
    /// # Panics
    ///
    /// Panics if [`Config::init`] has not been called yet.
    #[allow(clippy::expect_used)]
    pub fn global() -> Arc<Config> {
        CONFIG
            .get()
            .expect("Configuration not initialized - check if Config::init was called in main")
            .load_full()
    }
}

/// Interns a server name as `&'static str`, reusing the existing allocation across
/// repeated `SIGHUP` configuration reloads so heap usage cannot grow monotonically.
pub(crate) fn intern_static_server_name(name: &str) -> &'static str {
    static INTERNED_SERVER_NAMES: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashSet<&'static str>>,
    > = std::sync::OnceLock::new();
    let lock = INTERNED_SERVER_NAMES
        .get_or_init(|| std::sync::RwLock::new(std::collections::HashSet::new()));
    {
        let read_guard = lock.read().unwrap_or_else(|e| e.into_inner());
        if let Some(&existing) = read_guard.get(name) {
            return existing;
        }
    }
    let mut write_guard = lock.write().unwrap_or_else(|e| e.into_inner());
    if let Some(&existing) = write_guard.get(name) {
        return existing;
    }
    let leaked: &'static str = Box::leak(name.to_owned().into_boxed_str());
    write_guard.insert(leaked);
    leaked
}

/// Parses a dot-separated OID string (e.g. `"1.3.6.1.4.1.32473"`) into `u64` components.
///
/// Supports 64-bit arcs such as UUID-based OIDs (`2.25.<uuid-int>`).
///
/// # Errors
///
/// Returns an error if the string is empty or any dot-separated component is not a valid `u64`.
pub fn parse_pki_base_oid(oid_str: &str) -> Result<Vec<u64>, Error> {
    let trimmed = oid_str.trim();
    if trimmed.is_empty() {
        return Err(Error::msg("Invalid OID in config: must not be empty"));
    }
    trimmed
        .split('.')
        .map(|s| {
            s.parse::<u64>()
                .with_context(|| format!("Invalid OID component in config: '{}'", s))
        })
        .collect()
}

impl ServerConfig {
    /// Returns the configured graceful connection drain timeout.
    pub fn drain_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.graceful_shutdown_timeout_seconds)
    }

    /// Finalizes the server configuration by preparing internal state.
    ///
    /// Performs the following steps:
    ///
    /// 1. Parses raw reverse-route strings into [`ParsedRoute`] objects.
    /// 2. Compiles allowed-path regex patterns.
    /// 3. **Validates** the middleware layer names (catches typos early).
    /// 4. **Validates** HTTPS requirements (certificate presence).
    /// 5. **Validates** authentication requirements (JWT keys, mTLS certs).
    ///
    /// # Errors
    ///
    /// Returns an error on any validation failure, with a message identifying
    /// the offending server by name.
    pub fn finalize(&mut self) -> Result<(), Error> {
        self.finalize_with_registry(None)
    }

    /// Finalizes and validates the server configuration against an optional
    /// [`ServiceRegistry`](crate::ServiceRegistry).
    ///
    /// Resolves `service = "Web"` (`web_handler`) and `backend_type = "web"` (`handler`)
    /// fail-closed against `registry`, inherits default WAF/RBAC rules from registered
    /// `WebRouter` instances unless overridden in `Config.toml`, and defaults
    /// `router_params` when a `Router` contains exclusively local backends.
    ///
    /// # Errors
    ///
    /// Returns an error if any handler lookup, route validation, TLS loading, or
    /// layer constraint check fails.
    pub fn finalize_with_registry(
        &mut self,
        registry: Option<&crate::ServiceRegistry>,
    ) -> Result<(), Error> {
        if self.name.trim().is_empty() {
            return Err(Error::msg(
                "Configuration error: Server 'name' must not be empty.",
            ));
        }
        let static_name = intern_static_server_name(&self.name);
        self.static_name = Some(static_name);
        self.metrics = ServerMetrics::for_server(static_name);

        if let Some(ref oid_str) = self.pki_base_oid {
            self.parsed_pki_base_oid = Some(
                parse_pki_base_oid(oid_str)
                    .with_context(|| format!("{static_name}: invalid pki_base_oid"))?,
            );
        }

        let mut pki_info = ServerPkiInfo::default();

        // Eagerly pre-load TLS CertifiedKey if HTTPS is enabled (disk load skipped when `enabled = false`)
        if self.protocol == Protocol::Https {
            if let Some(cert_config) = &self.server_certs {
                if cert_config.ssl_certificate.trim().is_empty()
                    || cert_config.ssl_certificate_key.trim().is_empty()
                {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{}': [Server.server_certs] requires non-empty 'ssl_certificate' and 'ssl_certificate_key'.",
                        self.name
                    )));
                }
                if self.enabled {
                    let loaded_key = crate::tls_conf::load_certified_key(static_name, cert_config)?;
                    if let Some(leaf_der) = loaded_key.cert.first()
                        && let Ok((_, parsed_cert)) =
                            x509_parser::parse_x509_certificate(leaf_der.as_ref())
                    {
                        pki_info.server_cert_valid_until_unix =
                            Some(parsed_cert.validity().not_after.timestamp());
                    }
                    self.certified_key = Some(loaded_key);
                }
            } else {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{}': Protocol is 'https' but [Server.server_certs] (ssl_certificate/key) is missing.",
                    self.name
                )));
            }
        }

        // Extract CRL metadata if client_certs are configured
        if let Some(ref client_certs) = self.client_certs {
            ensure_uniform_crl_strictness(&self.name, client_certs)?;
            use rustls_pki_types::{CertificateRevocationListDer, pem::PemObject};
            for cc in client_certs {
                if let Some(ref crl_path) = cc.ssl_client_crl
                    && let Ok(crl_iter) = CertificateRevocationListDer::pem_file_iter(crl_path)
                {
                    for crl_res in crl_iter {
                        if let Ok(crl_der) = crl_res
                            && let Ok((_, parsed_crl)) = x509_parser::parse_x509_crl(crl_der.as_ref())
                        {
                            pki_info.crl_revoked_certs_count +=
                                parsed_crl.iter_revoked_certificates().count();
                            if let Some(next_up) = parsed_crl.next_update() {
                                let ts = next_up.timestamp();
                                pki_info.crl_next_update_unix = match pki_info.crl_next_update_unix {
                                    Some(existing) => Some(existing.min(ts)),
                                    None => Some(ts),
                                };
                            }
                        }
                    }
                }
            }
        }
        self.pki_info = pki_info;

        // Validate network binding requirements: if no tunnel is configured, ip and port are mandatory
        if self.tunnel.is_none() {
            if self.ip.is_none() {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{}': 'ip' is required when no [Server.tunnel] is configured.",
                    self.name
                )));
            }
            if self.port.is_none() {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{}': 'port' is required when no [Server.tunnel] is configured.",
                    self.name
                )));
            }
        }

        if self.connection_limits.max_connections == 0 {
            return Err(Error::msg(format!(
                "Configuration error in Server '{}': connection_limits.max_connections must be strictly greater than 0.",
                self.name
            )));
        }
        if self.connection_limits.max_connections_per_ip == 0 {
            return Err(Error::msg(format!(
                "Configuration error in Server '{}': connection_limits.max_connections_per_ip must be strictly greater than 0.",
                self.name
            )));
        }

        if self.service == ServiceType::Web {
            if self.rev_routes.as_ref().is_some_and(|m| !m.is_empty()) {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{}': Service 'Web' does not accept [Server.ReverseRoutes]. Use service = \"Router\" with backend_type = \"web\" to combine routes.",
                    self.name
                )));
            }
            let handler_name = self
                .web_handler
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    Error::msg(format!(
                        "Configuration error in Server '{}': Service 'Web' requires a non-empty 'web_handler'.",
                        self.name
                    ))
                })?;
            crate::registry::validate_handler_name(handler_name).map_err(|e| {
                Error::msg(format!(
                    "Configuration error in Server '{}': invalid 'web_handler': {e}",
                    self.name
                ))
            })?;
            let registered = registry
                .and_then(|reg| reg.get(handler_name))
                .ok_or_else(|| {
                    Error::msg(format!(
                        "Configuration error in Server '{}': Service 'Web' references unregistered web_handler '{}'.",
                        self.name, handler_name
                    ))
                })?;

            if self.allowed_pathes.is_none()
                && let Some(default_ap) = registered.default_allowed_pathes()
            {
                self.allowed_pathes = Some(default_ap.clone());
            }

            let has_rbac_enabled = self
                .layers
                .enabled
                .iter()
                .any(|l| l.eq_ignore_ascii_case("Rbac"));
            if self.rbac.is_none()
                && has_rbac_enabled
                && let Some(default_rbac) = registered.default_rbac_rules()
            {
                self.rbac = Some(default_rbac.clone());
            }
        } else if self.web_handler.is_some() {
            return Err(Error::msg(format!(
                "Configuration error in Server '{}': 'web_handler' is only valid when service = \"Web\".",
                self.name
            )));
        }

        self.init_parsed_routes_internal(registry, self.enabled)?;
        if self.service == ServiceType::Router
            && self.router_params.is_none()
            && !self.parsed_routes.is_empty()
            && self
                .parsed_routes
                .iter()
                .all(|route| route.backend_type.is_local_backend())
        {
            self.router_params = Some(RouterParams::default());
        }
        self.init_compiled_allowed_pathes()?;
        self.init_compiled_rbac()?;
        // === VALIDATION STEP ===
        // We attempt to build the layers here. If there is a typo (e.g. "Decompressionx")
        // or a missing config section, this will return an Error immediately.
        // We discard the result ('let _') because we only care if it fails.
        let _ = self
            .layers
            .build_middleware_layers_internal(&self.name, self.enabled)
            .with_context(|| format!("Configuration error in Server '{}'", self.name))?;
        // 3. === VALIDATION: HTTPS Requirements ===
        if self.protocol == Protocol::Https {
            // If Protocol is HTTPS, server_certs MUST be present
            if self.server_certs.is_none() {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{}': Protocol is 'https' but [Server.server_certs] (ssl_certificate/key) is missing.",
                    self.name
                )));
            }
        }
        // 4. Validate Authentication Requirements
        match self.authentication {
            AuthenticationMethod::ClientCert | AuthenticationMethod::OptionalClientCert => {
                if self.protocol != Protocol::Https {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{}': Authentication is '{:?}' (mTLS), but protocol is not 'https'.",
                        self.name, self.authentication
                    )));
                }
                if self.client_certs.as_ref().is_none_or(|c| c.is_empty()) {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{}': Authentication is '{:?}' (mTLS), but [[Server.client_certs]] is missing.",
                        self.name, self.authentication
                    )));
                }
                let has_crl = self
                    .client_certs
                    .as_deref()
                    .is_some_and(|cas| cas.iter().any(|c| c.ssl_client_crl.is_some()));
                if has_crl && self.server_certs.as_ref().is_some_and(|sc| sc.session_tickets) {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{}': 'server_certs.session_tickets = true' cannot be combined with 'ssl_client_crl' because stateless 12h tickets bypass CRL checks during session resumption.",
                        self.name
                    )));
                }
            }
            AuthenticationMethod::Jwt | AuthenticationMethod::OptionalJwt => {
                // A. Check if the Config Block exists
                let jwt_cfg = self.layers.jwt_config.as_ref().ok_or_else(|| {
                    Error::msg(format!(
                        "Configuration error in Server '{}': Authentication is '{:?}', but [Server.Layers.JWT] config section is missing.",
                        self.name, self.authentication
                    ))
                })?;

                // B. Check if keys are actually provided
                if jwt_cfg.jwt_public_keys.is_empty() {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{}': Authentication is '{:?}', but 'jwt_public_keys' list is empty.",
                        self.name, self.authentication
                    )));
                }

                // C. Check if the Layer is actually enabled in the list
                // We accept both "JwtAuth" (Internal name) and "JWT" (Alias)
                let layer_enabled =
                    self.layers.enabled.iter().any(|l| {
                        l.eq_ignore_ascii_case("JwtAuth") || l.eq_ignore_ascii_case("JWT")
                    });

                if !layer_enabled {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{}': Authentication is '{:?}', but the 'JwtAuth' layer is NOT in [Server.Layers.enabled]. You must enable the layer to perform the check.",
                        self.name, self.authentication
                    )));
                }
            }

            AuthenticationMethod::None => {
                // No specific config required for None
            }
        }

        // 4.5 Validate Fail-Closed RBAC Layer Consistency
        let has_rbac_layer = self
            .layers
            .enabled
            .iter()
            .any(|l| l.eq_ignore_ascii_case("Rbac"));
        if has_rbac_layer && self.rbac.as_ref().is_none_or(HashMap::is_empty) {
            return Err(Error::msg(format!(
                "Configuration error in Server '{}': Layer 'Rbac' is enabled in [Server.Layers.enabled], but [Server.rbac] is missing or empty.",
                self.name
            )));
        }
        if !has_rbac_layer && self.rbac.is_some() {
            return Err(Error::msg(format!(
                "Configuration error in Server '{}': [Server.rbac] is configured, but 'Rbac' is NOT in [Server.Layers.enabled]. Enable the 'Rbac' layer to enforce these rules.",
                self.name
            )));
        }

        // 4.6 Validate Cache & Logger Layer Consistency & Service Restrictions
        let has_cache_layer = self
            .layers
            .enabled
            .iter()
            .any(|l| l.eq_ignore_ascii_case("Cache"));
        if !has_cache_layer && self.layers.cache_config.is_some() {
            return Err(Error::msg(format!(
                "Configuration error in Server '{}': [Server.Layers.Cache] is configured, but 'Cache' is NOT in [Server.Layers.enabled]. Enable the 'Cache' layer to activate caching.",
                self.name
            )));
        }
        let has_logger_layer = self
            .layers
            .enabled
            .iter()
            .any(|l| l.eq_ignore_ascii_case("Logger"));
        if !has_logger_layer && self.layers.logger_config.is_some() {
            return Err(Error::msg(format!(
                "Configuration error in Server '{}': [Server.Layers.Logger] is configured, but 'Logger' is NOT in [Server.Layers.enabled]. Enable the 'Logger' layer or remove [Server.Layers.Logger].",
                self.name
            )));
        }
        if has_cache_layer && matches!(self.service, ServiceType::Idp | ServiceType::Admin) {
            return Err(Error::msg(format!(
                "Configuration error in Server '{}': Layer 'Cache' cannot be enabled on service '{:?}'.",
                self.name, self.service
            )));
        }

        let has_jwt_layer = self.layers.enabled.iter().any(|l| {
            l.eq_ignore_ascii_case("JwtAuth") || l.eq_ignore_ascii_case("JWT")
        });
        let has_strict_jwt_layer = has_jwt_layer
            && self.authentication != AuthenticationMethod::OptionalJwt
            && !self.layers.jwt_config.as_ref().is_some_and(|c| c.optional);

        // 5. Validate Service Requirements
        if self.service == ServiceType::Idp {
            let idp_params = self.idp_params.as_ref().ok_or_else(|| {
                Error::msg(format!(
                    "Configuration error in Server '{}': Service is 'Idp', but [Server.IdpParams] section is missing.",
                    self.name
                ))
            })?;
            
            if idp_params.jwt_private_key.trim().is_empty() {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{}': [Server.IdpParams] requires non-empty 'jwt_private_key'.",
                    self.name
                )));
            }
            if self.enabled {
                // Validate that IdP private key can be loaded
                common::load_encoding_key(&idp_params.jwt_private_key)
                    .with_context(|| format!("{}: Failed to load IdP private key", self.name))?;
            }

            validate_idp_cookie_and_redirect(idp_params, &self.name)?;

            if idp_params.cookie_name.starts_with("__Host-") {
                if self.protocol != Protocol::Https {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{}': Service is 'Idp' using '__Host-' cookie, but Protocol is not 'Https'. This will be rejected by browsers.",
                        self.name
                    )));
                }
                if idp_params
                    .cookie_domain
                    .as_deref()
                    .is_some_and(|d| !d.trim().is_empty())
                {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{}': Service is 'Idp' using '__Host-' cookie, which forbids setting 'cookie_domain' per RFC 6265bis.",
                        self.name
                    )));
                }
            }
        } else if self.service == ServiceType::StaticFiles {
            let params = self.static_files_params.as_ref().ok_or_else(|| {
                Error::msg(format!(
                    "Configuration error in Server '{}': Service is 'StaticFiles', but [Server.StaticFilesParams] section is missing.",
                    self.name
                ))
            })?;
            
            if !std::path::Path::new(&params.root).is_dir() {
                tracing::warn!(
                    "Server '{}': StaticFiles root '{}' does not exist (yet). Files will return 404.",
                    self.name, params.root
                );
            }
        } else if self.service == ServiceType::Admin
            && matches!(
                self.authentication,
                AuthenticationMethod::None | AuthenticationMethod::OptionalJwt
            )
            && !has_strict_jwt_layer
            && !has_rbac_layer
        {
            if self.tunnel.is_some() {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{}': Service 'Admin' without authentication cannot be exposed over a tunnel.",
                    self.name
                )));
            }
            let is_loopback = self.ip.as_deref().is_some_and(|ip| {
                ip.eq_ignore_ascii_case("localhost")
                    || ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback())
            });
            if !is_loopback {
                return Err(Error::msg(format!(
                    "Configuration error in Server '{}': Service 'Admin' without authentication must bind to a loopback address (127.0.0.1 or ::1).",
                    self.name
                )));
            }
        }

        if self.service == ServiceType::Router {
            for route in &self.parsed_routes {
                if route.backend_type == RouteBackendType::Admin
                    && matches!(
                        self.authentication,
                        AuthenticationMethod::None | AuthenticationMethod::OptionalJwt
                    )
                    && !has_strict_jwt_layer
                    && !has_rbac_layer
                {
                    return Err(Error::msg(format!(
                        "Configuration error in Server '{}': Route '{}' with backend_type 'admin' requires authentication or an active 'Rbac' layer with [Server.rbac].",
                        self.name, route.prefix
                    )));
                }
            }
        }

        // Apply atomic log-level gate immediately for standalone callers/tests without
        // clobbering the active global config during a SIGHUP dry-run validation.
        if Config::try_global().is_none() {
            let effective = self.effective_log_level();
            self.metrics.set_server_log_level(effective);
            if effective.is_some() {
                HAS_PER_SERVER_LOG_LEVEL_OVERRIDES
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }

        Ok(())
    }

    /// Returns the effective per-server minimum log level (`None` means inherit global).
    pub fn effective_log_level(&self) -> Option<LogLevel> {
        self.log_level
    }

    /// Returns the effective minimum log level for `LoggerLayer` (`[Server.Layers.Logger].level`
    /// overrides `[[Server]].log_level`, which inherits global `None` when omitted).
    pub fn effective_logger_level(&self) -> Option<LogLevel> {
        self.layers
            .logger_config
            .as_ref()
            .and_then(|cfg| cfg.level)
            .or_else(|| self.effective_log_level())
    }

    /// Returns the socket address computed from the IP and port configuration.
    ///
    /// The special IP value `"local"` resolves to the machine's primary
    /// local IP address at runtime.
    pub fn get_server_ip(&self) -> Result<SocketAddr, Error> {
        let ip = self.ip.as_deref().ok_or_else(|| {
            Error::msg(format!("Configuration error in Server '{}': 'ip' is not configured", self.name))
        })?;
        let port = self.port.ok_or_else(|| {
            Error::msg(format!("Configuration error in Server '{}': 'port' is not configured", self.name))
        })?;

        let ip_str = if ip == "local" {
            local_ip_address::local_ip()?.to_string()
        } else {
            ip.to_string()
        };
        format!("{}:{}", ip_str, port)
            .parse()
            .with_context(|| format!("Invalid address: {}:{}", ip_str, port))
    }

    /// Builds a [`RouteTarget`] from upstream strings and resilience parameters.
    #[allow(clippy::too_many_arguments)]
    fn build_route_target(
        upstreams: &[String],
        proto_str: &str,
        strategy: LbStrategy,
        cooldown_seconds: Option<u64>,
        max_retries: Option<usize>,
        failure_threshold: Option<usize>,
        max_retry_buffer_bytes: Option<usize>,
        active_health_check_interval: Option<u64>,
    ) -> Result<RouteTarget, Error> {
        let mut upstream_nodes = Vec::with_capacity(upstreams.len());
        for upstream in upstreams {
            let uri_str = if upstream.starts_with("http://") || upstream.starts_with("https://") {
                upstream.to_string()
            } else {
                format!("{proto_str}://{upstream}")
            };

            let uri = uri_str
                .parse::<Uri>()
                .with_context(|| format!("Invalid upstream URI: {uri_str}"))?;

            upstream_nodes.push(UpstreamNode::new(uri));
        }

        Ok(RouteTarget {
            upstreams: upstream_nodes,
            strategy,
            rr_counter: std::sync::atomic::AtomicUsize::new(0),
            cooldown_seconds: cooldown_seconds.unwrap_or(10),
            max_retries: max_retries.unwrap_or(2),
            failure_threshold: failure_threshold.unwrap_or(3).max(1),
            max_retry_buffer_bytes: max_retry_buffer_bytes.unwrap_or(65_536),
            active_health_check_interval: active_health_check_interval.unwrap_or(0),
            grpc_pool: tokio::sync::RwLock::new(None),
            grpc_reflection_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Validates and compiles fan-out sub-targets for an `aggregate` route.
    fn parse_aggregate_targets(
        prefix: &str,
        cfg: &RouteConfig,
        proto_str: &str,
    ) -> Result<Vec<Arc<ParsedAggregateTarget>>, Error> {
        if !cfg.upstreams.is_empty() {
            return Err(Error::msg(format!(
                "Configuration error: Aggregate route '{}' must define 'targets' instead of top-level 'upstreams'.",
                prefix
            )));
        }
        if cfg.targets.is_empty() {
            return Err(Error::msg(format!(
                "Configuration error: Aggregate route '{}' must define at least one target.",
                prefix
            )));
        }

        let mut seen_keys = HashSet::with_capacity(cfg.targets.len());
        let mut parsed = Vec::with_capacity(cfg.targets.len());

        for t in &cfg.targets {
            let key = t.key.trim();
            if key.is_empty() || key == "_errors" {
                return Err(Error::msg(format!(
                    "Configuration error: Aggregate route '{}' has invalid target key '{}'.",
                    prefix, t.key
                )));
            }
            if !seen_keys.insert(key.to_string()) {
                return Err(Error::msg(format!(
                    "Configuration error: Aggregate route '{}' has duplicate target key '{}'.",
                    prefix, key
                )));
            }
            if !matches!(
                t.backend_type,
                RouteBackendType::Rest | RouteBackendType::GrpcTranscoding
            ) {
                return Err(Error::msg(format!(
                    "Configuration error: Aggregate route '{}' target '{}' only supports backend_type 'rest' or 'grpc_transcoding'.",
                    prefix, key
                )));
            }
            if t.upstreams.is_empty() {
                return Err(Error::msg(format!(
                    "Configuration error: Aggregate route '{}' target '{}' has no upstreams defined.",
                    prefix, key
                )));
            }
            if !t.path.starts_with('/') {
                return Err(Error::msg(format!(
                    "Configuration error: Aggregate route '{}' target '{}' path '{}' must start with '/'.",
                    prefix, key, t.path
                )));
            }

            let target_uri: Uri = t.path.parse().with_context(|| {
                format!(
                    "Configuration error: Aggregate route '{}' target '{}' has invalid path '{}'",
                    prefix, key, t.path
                )
            })?;
            if target_uri.scheme().is_some() || target_uri.authority().is_some() {
                return Err(Error::msg(format!(
                    "Configuration error: Aggregate route '{}' target '{}' path '{}' must be a relative path without scheme or host.",
                    prefix, key, t.path
                )));
            }

            if t.backend_type == RouteBackendType::GrpcTranscoding {
                let segments: Vec<&str> = target_uri
                    .path()
                    .trim_start_matches('/')
                    .split('/')
                    .collect();
                if segments.len() != 2 || segments[0].is_empty() || segments[1].is_empty() {
                    return Err(Error::msg(format!(
                        "Configuration error: Aggregate route '{}' gRPC target '{}' path '{}' must match '/<Package.Service>/<Method>'.",
                        prefix, key, t.path
                    )));
                }
            }

            let method = match &t.method {
                Some(raw_method) => {
                    let trimmed = raw_method.trim().to_ascii_uppercase();
                    let parsed_method = Method::from_bytes(trimmed.as_bytes()).with_context(|| {
                        format!(
                            "Configuration error: Aggregate route '{}' target '{}' has invalid HTTP method '{}'",
                            prefix, key, raw_method
                        )
                    })?;
                    if t.backend_type == RouteBackendType::GrpcTranscoding
                        && parsed_method != Method::POST
                    {
                        return Err(Error::msg(format!(
                            "Configuration error: Aggregate route '{}' gRPC target '{}' only supports POST method (got '{}').",
                            prefix, key, parsed_method
                        )));
                    }
                    Some(parsed_method)
                }
                None => None,
            };

            let route_target = Self::build_route_target(
                &t.upstreams,
                proto_str,
                t.strategy.clone(),
                t.cooldown_seconds,
                t.max_retries,
                t.failure_threshold,
                t.max_retry_buffer_bytes,
                t.active_health_check_interval,
            )?;

            if t.timeout_ms == Some(0) {
                return Err(Error::msg(format!(
                    "Configuration error: Aggregate route '{}' target '{}' timeout_ms must be greater than 0.",
                    prefix, key
                )));
            }

            let forward_query = t
                .forward_query
                .as_ref()
                .map(|list| list.iter().map(|s| s.trim().to_string()).collect());
            let forward_headers = t
                .forward_headers
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let escaped_key = serde_json::to_string(key).with_context(|| {
                format!(
                    "Configuration error: Aggregate route '{}' target '{}' key could not be JSON-encoded",
                    prefix, key
                )
            })?;
            let json_key_prefix = Bytes::from(format!("{escaped_key}:"));
            let pinned_query_keys: HashSet<String> = target_uri
                .query()
                .filter(|q| !q.is_empty())
                .map(|tq| {
                    url::form_urlencoded::parse(tq.as_bytes())
                        .map(|(k, _)| k.into_owned())
                        .collect()
                })
                .unwrap_or_default();

            parsed.push(Arc::new(ParsedAggregateTarget {
                key: key.to_string(),
                json_key_prefix,
                backend_type: t.backend_type.clone(),
                target: Arc::new(route_target),
                target_uri,
                pinned_query_keys,
                method,
                required: t.required,
                forward_query,
                forward_headers,
                timeout_ms: t.timeout_ms,
            }));
        }

        Ok(parsed)
    }

    /// Compiles and validates the per-route upstream header sanitization policy (`S-05`).
    fn build_route_header_policy(
        prefix: &str,
        cfg: &RouteConfig,
        cookie_fallback: Option<&str>,
        aggregate_targets: &[Arc<ParsedAggregateTarget>],
    ) -> Result<RouteHeaderPolicy, Error> {
        if cfg.strip_authorization == Some(true) && cfg.forward_authorization == Some(true) {
            return Err(Error::msg(format!(
                "Configuration error: Route '{}' sets both 'strip_authorization = true' and 'forward_authorization = true'.",
                prefix
            )));
        }

        let mut allowlist: Option<HashSet<String>> = None;
        let mut allowlist_has_auth = false;
        let mut allowlist_has_cookie = false;

        if let Some(raw_headers) = &cfg.forward_headers {
            let mut set = HashSet::with_capacity(raw_headers.len());
            for raw in raw_headers {
                let normalized = raw.trim().to_ascii_lowercase();
                if normalized.is_empty()
                    || hyper::header::HeaderName::from_bytes(normalized.as_bytes()).is_err()
                {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' forward_headers contains invalid HTTP header name '{}'.",
                        prefix, raw
                    )));
                }
                if normalized == "authorization" {
                    allowlist_has_auth = true;
                } else if normalized == "cookie" {
                    allowlist_has_cookie = true;
                }
                set.insert(normalized);
            }
            allowlist = Some(set);
        }

        if cfg.strip_authorization == Some(true) && allowlist_has_auth {
            return Err(Error::msg(format!(
                "Configuration error: Route '{}' sets 'strip_authorization = true' while also allowing 'authorization' in 'forward_headers'.",
                prefix
            )));
        }

        let mut strip_cookie_names = HashSet::new();
        for raw_name in &cfg.strip_cookie_names {
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                return Err(Error::msg(format!(
                    "Configuration error: Route '{}' strip_cookie_names must not contain empty cookie names.",
                    prefix
                )));
            }
            strip_cookie_names.insert(trimmed.to_string());
        }

        if cfg.strip_cookies == Some(true) && !strip_cookie_names.is_empty() {
            return Err(Error::msg(format!(
                "Configuration error: Route '{}' sets 'strip_cookies = true' together with non-empty 'strip_cookie_names'.",
                prefix
            )));
        }
        if cfg.strip_cookies == Some(true) && allowlist_has_cookie {
            return Err(Error::msg(format!(
                "Configuration error: Route '{}' sets 'strip_cookies = true' while also allowing 'cookie' in 'forward_headers'.",
                prefix
            )));
        }

        let forward_all_cookies =
            (cfg.strip_cookies == Some(false) && cfg.strip_cookie_names.is_empty())
                || allowlist_has_cookie;
        if !forward_all_cookies
            && let Some(cb) = cookie_fallback.map(str::trim).filter(|s| !s.is_empty())
        {
            strip_cookie_names.insert(cb.to_string());
        }

        let strip_authorization = match (cfg.strip_authorization, cfg.forward_authorization) {
            (Some(false), _) | (_, Some(true)) => false,
            (Some(true), _) => true,
            (None, _) => !allowlist_has_auth,
        };

        let strip_cookies = match cfg.strip_cookies {
            Some(v) => v,
            None => cfg.strip_cookie_names.is_empty() && !allowlist_has_cookie,
        };

        let preserve_authorization_for_subtargets = aggregate_targets
            .iter()
            .any(|t| t.forward_headers.contains("authorization"));
        let preserve_cookies_for_subtargets = aggregate_targets
            .iter()
            .any(|t| t.forward_headers.contains("cookie"));

        Ok(RouteHeaderPolicy {
            strip_authorization,
            strip_cookies,
            strip_cookie_names,
            forward_headers: allowlist,
            preserve_authorization_for_subtargets,
            preserve_cookies_for_subtargets,
        })
    }

    /// Parses the raw reverse route configuration into structured [`ParsedRoute`] objects.
    ///
    /// Routes are sorted by prefix length (longest first) so that the most
    /// specific prefix wins during matching.
    /// Parses raw reverse-proxy routes into [`ParsedRoute`] entries without a [`ServiceRegistry`](crate::ServiceRegistry).
    pub fn init_parsed_routes(&mut self) -> Result<(), Error> {
        self.init_parsed_routes_with_registry(None)
    }

    /// Parses and validates raw reverse-proxy routes into [`ParsedRoute`] entries,
    /// resolving any `backend_type = "web"` handlers against `registry`.
    ///
    /// # Errors
    ///
    /// Returns an error if any route configuration violates validation or security checks
    /// (`S-02`, `S-03`, `S-04`).
    pub fn init_parsed_routes_with_registry(
        &mut self,
        registry: Option<&crate::ServiceRegistry>,
    ) -> Result<(), Error> {
        self.init_parsed_routes_internal(registry, self.enabled)
    }

    fn init_parsed_routes_internal(
        &mut self,
        registry: Option<&crate::ServiceRegistry>,
        load_files_from_disk: bool,
    ) -> Result<(), Error> {
        let mut rules = Vec::new();
        if let Some(map) = &self.rev_routes {
            // Determine the upstream protocol from RouterParams (defaults to HTTP).
            let proto = self
                .router_params
                .as_ref()
                .map(|p| p.protocol)
                .unwrap_or_default();
            let proto_str = match proto {
                Protocol::Https => "https",
                Protocol::Http => "http",
            };
            let cookie_fallback = self
                .layers
                .jwt_config
                .as_ref()
                .and_then(|j| j.cookie_fallback.as_deref());

            for (prefix, cfg) in map {
                if cfg.deadline_ms == Some(0) {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' deadline_ms must be greater than 0.",
                        prefix
                    )));
                }
                if cfg.max_request_bytes == Some(0) {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' max_request_bytes must be greater than 0.",
                        prefix
                    )));
                }
                if cfg.max_response_bytes == Some(0) {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' max_response_bytes must be greater than 0.",
                        prefix
                    )));
                }
                let max_request_bytes = cfg
                    .max_request_bytes
                    .unwrap_or(DEFAULT_MAX_BUFFERED_REQUEST_BYTES);
                let max_response_bytes = cfg
                    .max_response_bytes
                    .unwrap_or(DEFAULT_MAX_AGGREGATE_RESPONSE_BYTES);

                if cfg.backend_type == RouteBackendType::Aggregate {
                    let aggregate_targets =
                        Self::parse_aggregate_targets(prefix, cfg, proto_str)?;
                    let header_policy = Self::build_route_header_policy(
                        prefix,
                        cfg,
                        cookie_fallback,
                        &aggregate_targets,
                    )?;
                    let empty_target = Self::build_route_target(
                        &[],
                        proto_str,
                        cfg.strategy.clone(),
                        cfg.cooldown_seconds,
                        cfg.max_retries,
                        cfg.failure_threshold,
                        cfg.max_retry_buffer_bytes,
                        cfg.active_health_check_interval,
                    )?;
                    rules.push(ParsedRoute {
                        prefix: prefix.clone(),
                        target: Arc::new(empty_target),
                        backend_type: cfg.backend_type.clone(),
                        aggregate_targets,
                        aggregate_payload_mode: cfg.payload_mode,
                        expose_upstream_errors: cfg.expose_upstream_errors,
                        aggregate_deadline_ms: cfg.deadline_ms,
                        max_request_bytes,
                        max_response_bytes,
                        header_policy,
                        retry_put_delete: cfg.retry_put_delete.unwrap_or(true),
                        local_backend: None,
                    });
                    continue;
                }

                if !cfg.targets.is_empty() {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' defines 'targets', which is only valid for backend_type = \"aggregate\".",
                        prefix
                    )));
                }

                if matches!(
                    cfg.backend_type,
                    RouteBackendType::Web
                        | RouteBackendType::StaticFiles
                        | RouteBackendType::Redirect
                        | RouteBackendType::Mock
                ) {
                    if !cfg.upstreams.is_empty() {
                        return Err(Error::msg(format!(
                            "Configuration error: Local route '{}' with backend_type '{:?}' must not define 'upstreams'.",
                            prefix, cfg.backend_type
                        )));
                    }
                    let local = Self::parse_local_backend(prefix, cfg, registry, load_files_from_disk)?;
                    let header_policy =
                        Self::build_route_header_policy(prefix, cfg, cookie_fallback, &[])?;
                    let empty_target = Self::build_route_target(
                        &[],
                        proto_str,
                        cfg.strategy.clone(),
                        cfg.cooldown_seconds,
                        cfg.max_retries,
                        cfg.failure_threshold,
                        cfg.max_retry_buffer_bytes,
                        cfg.active_health_check_interval,
                    )?;
                    rules.push(ParsedRoute {
                        prefix: prefix.clone(),
                        target: Arc::new(empty_target),
                        backend_type: cfg.backend_type.clone(),
                        aggregate_targets: Vec::new(),
                        aggregate_payload_mode: AggregatePayloadMode::default(),
                        expose_upstream_errors: false,
                        aggregate_deadline_ms: None,
                        max_request_bytes,
                        max_response_bytes,
                        header_policy,
                        retry_put_delete: cfg.retry_put_delete.unwrap_or(true),
                        local_backend: Some(local),
                    });
                    continue;
                }

                if cfg.upstreams.is_empty() && cfg.backend_type != RouteBackendType::Admin {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' has no upstreams defined.",
                        prefix
                    )));
                }

                let header_policy =
                    Self::build_route_header_policy(prefix, cfg, cookie_fallback, &[])?;

                let target = Self::build_route_target(
                    &cfg.upstreams,
                    proto_str,
                    cfg.strategy.clone(),
                    cfg.cooldown_seconds,
                    cfg.max_retries,
                    cfg.failure_threshold,
                    cfg.max_retry_buffer_bytes,
                    cfg.active_health_check_interval,
                )?;

                rules.push(ParsedRoute {
                    prefix: prefix.clone(),
                    target: Arc::new(target),
                    backend_type: cfg.backend_type.clone(),
                    aggregate_targets: Vec::new(),
                    aggregate_payload_mode: AggregatePayloadMode::default(),
                    expose_upstream_errors: false,
                    aggregate_deadline_ms: None,
                    max_request_bytes,
                    max_response_bytes,
                    header_policy,
                    retry_put_delete: cfg.retry_put_delete.unwrap_or(true),
                    local_backend: None,
                });
            }
        }
        // Sort by descending prefix length for longest-prefix-first matching.
        rules.sort_by_key(|a| std::cmp::Reverse(a.prefix.len()));
        self.parsed_routes = rules;
        Ok(())
    }

    /// Validates and builds a [`ParsedLocalBackend`] for `Web`, `StaticFiles`, `Redirect`,
    /// or `Mock` router routes (`S-02`, `S-03`, `S-04`).
    fn parse_local_backend(
        prefix: &str,
        cfg: &RouteConfig,
        registry: Option<&crate::ServiceRegistry>,
        load_files_from_disk: bool,
    ) -> Result<ParsedLocalBackend, Error> {
        match cfg.backend_type {
            RouteBackendType::Web => {
                let handler_name = cfg
                    .handler
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::msg(format!(
                            "Configuration error: Route '{}' with backend_type = \"web\" requires a non-empty 'handler'.",
                            prefix
                        ))
                    })?;
                crate::registry::validate_handler_name(handler_name).with_context(|| {
                    format!(
                        "Configuration error: Route '{}' invalid 'handler' name",
                        prefix
                    )
                })?;
                if !registry.is_some_and(|reg| reg.contains(handler_name)) {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' with backend_type = \"web\" references unregistered handler '{}'.",
                        prefix, handler_name
                    )));
                }
                Ok(ParsedLocalBackend::Web {
                    handler: handler_name.to_owned(),
                    strip_prefix: cfg.strip_prefix.unwrap_or(false),
                })
            }
            RouteBackendType::StaticFiles => {
                let root_dir = cfg
                    .root_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::msg(format!(
                            "Configuration error: Route '{}' with backend_type = \"static_files\" requires a non-empty 'root_dir'.",
                            prefix
                        ))
                    })?
                    .to_owned();
                let index_file = cfg
                    .index_file
                    .clone()
                    .unwrap_or_else(|| "index.html".to_string());
                if index_file.trim().is_empty()
                    || index_file.contains(['/', '\\', '\0'])
                    || index_file.contains("..")
                {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' has unsafe 'index_file' ('{}'). Must be a plain filename without '/', '\\', or '..'.",
                        prefix, index_file
                    )));
                }
                if !std::path::Path::new(&root_dir).is_dir() {
                    tracing::warn!(
                        "Route '{}': static_files root_dir '{}' does not exist (yet). Files will return 404.",
                        prefix,
                        root_dir
                    );
                }
                Ok(ParsedLocalBackend::StaticFiles {
                    root_dir,
                    spa_fallback: cfg.spa_fallback,
                    index_file,
                    strip_prefix: cfg.strip_prefix.unwrap_or(true),
                })
            }
            RouteBackendType::Redirect => {
                let raw_status = cfg.redirect_status.unwrap_or(308);
                let status = match raw_status {
                    301 => StatusCode::MOVED_PERMANENTLY,
                    302 => StatusCode::FOUND,
                    307 => StatusCode::TEMPORARY_REDIRECT,
                    308 => StatusCode::PERMANENT_REDIRECT,
                    _ => {
                        return Err(Error::msg(format!(
                            "Configuration error: Route '{}' redirect_status {} is invalid (allowed: 301, 302, 307, 308).",
                            prefix, raw_status
                        )));
                    }
                };
                let (target, header_val) =
                    validate_redirect_target(prefix, cfg.redirect_target.as_deref())?;
                let static_location = (!cfg.preserve_path).then_some(header_val);
                Ok(ParsedLocalBackend::Redirect {
                    status,
                    target,
                    static_location,
                    preserve_path: cfg.preserve_path,
                })
            }
            RouteBackendType::Mock => {
                let raw_status = cfg.mock_status.unwrap_or(200);
                if !(100..=599).contains(&raw_status) {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' mock_status {} must be between 100 and 599.",
                        prefix, raw_status
                    )));
                }
                let status = StatusCode::from_u16(raw_status).with_context(|| {
                    format!(
                        "Configuration error: Route '{}' invalid mock_status {}",
                        prefix, raw_status
                    )
                })?;
                let raw_ct = cfg
                    .mock_content_type
                    .as_deref()
                    .unwrap_or("application/json");
                if raw_ct.trim().is_empty() || raw_ct.bytes().any(|b| b.is_ascii_control()) {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' mock_content_type must be non-empty without control characters.",
                        prefix
                    )));
                }
                let content_type = HeaderValue::from_str(raw_ct).with_context(|| {
                    format!(
                        "Configuration error: Route '{}' invalid mock_content_type header '{}'",
                        prefix, raw_ct
                    )
                })?;

                if cfg.mock_body.is_some() && cfg.mock_body_file.is_some() {
                    return Err(Error::msg(format!(
                        "Configuration error: Route '{}' cannot set both 'mock_body' and 'mock_body_file'.",
                        prefix
                    )));
                }
                let body = match (&cfg.mock_body, &cfg.mock_body_file) {
                    (Some(inline), None) => Bytes::copy_from_slice(inline.as_bytes()),
                    (None, Some(path)) => {
                        if path.trim().is_empty() {
                            return Err(Error::msg(format!(
                                "Configuration error: Route '{}' mock_body_file must not be empty.",
                                prefix
                            )));
                        }
                        if load_files_from_disk {
                            let data = fs::read(path).with_context(|| {
                                format!(
                                    "Configuration error: Route '{}' failed to read mock_body_file '{}'",
                                    prefix, path
                                )
                            })?;
                            Bytes::from(data)
                        } else {
                            Bytes::new()
                        }
                    }
                    (None, None) => Bytes::new(),
                    (Some(_), Some(_)) => unreachable!("checked mutual exclusion above"),
                };

                Ok(ParsedLocalBackend::Mock {
                    status,
                    content_type,
                    body,
                })
            }
            RouteBackendType::Rest
            | RouteBackendType::GrpcPassthrough
            | RouteBackendType::GrpcTranscoding
            | RouteBackendType::Admin
            | RouteBackendType::Aggregate => Err(Error::msg(format!(
                "Configuration error: Route '{}' backend_type '{:?}' is not a local route backend.",
                prefix, cfg.backend_type
            ))),
        }
    }
}

/// Validates an edge `redirect_target` against CRLF/control-character injection,
/// protocol-relative open redirects (`//evil.example`, `/\evil.example`), and
/// unsafe schemes (`javascript:`, `data:`). Only relative paths starting with a
/// single `'/'` or absolute `http://`/`https://` URLs with a host are permitted.
fn validate_redirect_target(
    prefix: &str,
    raw_opt: Option<&str>,
) -> Result<(String, HeaderValue), Error> {
    let raw = raw_opt.ok_or_else(|| {
        Error::msg(format!(
            "Configuration error: Route '{}' with backend_type = \"redirect\" requires 'redirect_target'.",
            prefix
        ))
    })?;
    if raw.is_empty() || raw != raw.trim() {
        return Err(Error::msg(format!(
            "Configuration error: Route '{}' redirect_target must be non-empty without leading or trailing whitespace.",
            prefix
        )));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::msg(format!(
            "Configuration error: Route '{}' redirect_target contains forbidden control characters.",
            prefix
        )));
    }

    let valid_relative =
        raw.starts_with('/') && !raw.starts_with("//") && !raw.starts_with("/\\");
    let lower = raw.to_ascii_lowercase();
    let valid_http_url = (lower.starts_with("http://") || lower.starts_with("https://"))
        && url::Url::parse(raw)
            .ok()
            .and_then(|u| u.host_str().map(|h| !h.is_empty()))
            .unwrap_or(false);

    if !valid_relative && !valid_http_url {
        return Err(Error::msg(format!(
            "Configuration error: Route '{}' redirect_target '{}' must start with a single '/' (not '//' or '/\\') or be an http(s):// URL with host.",
            prefix, raw
        )));
    }

    let header_val = HeaderValue::from_str(raw).with_context(|| {
        format!(
            "Configuration error: Route '{}' redirect_target '{}' is not a valid HTTP Location header",
            prefix, raw
        )
    })?;

    Ok((raw.to_owned(), header_val))
}

impl ServerConfig {
    /// Compiles the raw allowed path patterns into [`CompiledAllowedPathes`].
    ///
    /// If no allowed paths are configured, creates an empty default (which
    /// means the Inspection layer will block everything).
    pub fn init_compiled_allowed_pathes(&mut self) -> Result<(), Error> {
        let raw = self.allowed_pathes.clone().unwrap_or_default();
        self.compiled_allowed_pathes = Some(Arc::new(CompiledAllowedPathes::from_raw(&raw)?));
        Ok(())
    }

    /// Compiles fine-grained RBAC rules into [`CompiledRbac`].
    ///
    /// # Errors
    ///
    /// Returns an error if any pattern in `[Server.rbac]` has invalid syntax.
    pub fn init_compiled_rbac(&mut self) -> Result<(), Error> {
        self.compiled_rbac = match &self.rbac {
            Some(raw) => Some(Arc::new(CompiledRbac::from_raw(raw)?)),
            None => None,
        };
        Ok(())
    }
}

impl CompiledAllowedPathes {
    /// Compiles raw string patterns from [`AllowedPathes`] into [`Regex`] objects.
    ///
    /// # Errors
    ///
    /// Returns an error if any regex pattern is invalid.
    pub fn from_raw(raw: &AllowedPathes) -> Result<Self, Error> {
        let compile_method_rules =
            |opt_map: &Option<HashMap<String, Vec<String>>>| -> Result<MethodRules, Error> {
                let mut exact = HashMap::new();
                let mut prefix = Vec::new();

                if let Some(map) = opt_map {
                    for (pattern, patterns) in map {
                        let regexes: Result<Vec<_>, _> =
                            patterns.iter().map(|p| Regex::new(p)).collect();
                        let regexes = regexes
                            .map_err(|e| Error::msg(format!("Regex error for '{pattern}': {e}")))?;

                        if pattern.ends_with('*') {
                            // Strip trailing `*`: keeps trailing `/` for `"/api/*"`, or prefix `"/api"` for `"/api*"`
                            let pfx = &pattern[..pattern.len() - 1];
                            prefix.push((pfx.to_string(), regexes));
                        } else {
                            exact.insert(pattern.clone(), regexes);
                        }
                    }
                }

                // Deterministic longest-prefix match: sort descending by prefix length
                prefix.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

                Ok(MethodRules { exact, prefix })
            };

        Ok(Self {
            get: compile_method_rules(&raw.get)?,
            post: compile_method_rules(&raw.post)?,
            put: compile_method_rules(&raw.put)?,
            delete: compile_method_rules(&raw.delete)?,
            patch: compile_method_rules(&raw.patch)?,
            head: compile_method_rules(&raw.head)?,
        })
    }

    /// Checks whether a `(method, path, query)` triple matches the allowed rules.
    ///
    /// The full path (including query string if present) is tested against every
    /// regex pattern registered for the given method and base path.
    ///
    /// Returns `false` for unrecognised HTTP methods or for paths that have no
    /// matching regex rules.
    pub fn is_allowed(&self, method: &str, path: &str, query: &str) -> bool {
        let full_path = if query.is_empty() {
            std::borrow::Cow::Borrowed(path)
        } else {
            std::borrow::Cow::Owned(format!("{path}?{query}"))
        };

        match method {
            "GET" => self.get.is_allowed(path, &full_path),
            "POST" => self.post.is_allowed(path, &full_path),
            "PUT" => self.put.is_allowed(path, &full_path),
            "DELETE" => self.delete.is_allowed(path, &full_path),
            "PATCH" => self.patch.is_allowed(path, &full_path),
            "HEAD" => {
                self.head.is_allowed(path, &full_path) || self.get.is_allowed(path, &full_path)
            }
            "OPTIONS" => {
                self.get.is_allowed(path, &full_path)
                    || self.post.is_allowed(path, &full_path)
                    || self.put.is_allowed(path, &full_path)
                    || self.delete.is_allowed(path, &full_path)
                    || self.patch.is_allowed(path, &full_path)
                    || self.head.is_allowed(path, &full_path)
            }
            _ => false,
        }
    }
}

/// Pre-compiled granular Role-Based Access Control lookup structure.
///
/// Supports method-specific and method-agnostic exact path matching (O(1) lookup)
/// as well as longest-prefix wildcard matching (`*` suffix).
#[derive(Debug, Clone, Default)]
pub struct CompiledRbac {
    /// Method-agnostic exact path matches: path -> required_roles
    pub exact: HashMap<String, Vec<UserRole>>,
    /// Method-agnostic wildcard / prefix matches: (prefix, required_roles) sorted by descending prefix length
    pub prefix: Vec<(String, Vec<UserRole>)>,
    /// Method-specific exact path matches: HTTP method (uppercase) -> (path -> required_roles)
    pub method_exact: HashMap<String, HashMap<String, Vec<UserRole>>>,
    /// Method-specific wildcard / prefix matches: HTTP method (uppercase) -> sorted (prefix, required_roles)
    pub method_prefix: HashMap<String, Vec<(String, Vec<UserRole>)>>,
}

impl CompiledRbac {
    /// Normalizes a path for exact RBAC matching by stripping trailing slashes
    /// (preserving `"/"`).
    #[inline]
    fn normalize_exact_key(path: &str) -> &str {
        if path.len() > 1 {
            let trimmed = path.trim_end_matches('/');
            if trimmed.is_empty() { "/" } else { trimmed }
        } else {
            path
        }
    }

    /// Splits and validates an optional `"METHOD /path"` key into `(Some("METHOD"), "/path")`.
    ///
    /// # Errors
    ///
    /// Rejects empty keys, unsupported HTTP methods, paths not starting with `'/'`,
    /// semicolon matrix parameters (`;` / `%3b`), and mid-path `*` wildcards.
    fn parse_rbac_key(pattern: &str) -> Result<(Option<String>, &str), Error> {
        if pattern.is_empty() {
            return Err(Error::msg("Invalid RBAC pattern '': pattern must not be empty"));
        }

        let (method_opt, path_pattern) = if pattern.contains(char::is_whitespace) {
            let Some((method, rest)) = pattern.split_once(' ') else {
                return Err(Error::msg(format!(
                    "Invalid RBAC pattern '{pattern}': expected 'METHOD /path'"
                )));
            };
            if rest.is_empty() || rest.contains(char::is_whitespace) {
                return Err(Error::msg(format!(
                    "Invalid RBAC pattern '{pattern}': unexpected whitespace in path"
                )));
            }
            let upper = method.to_ascii_uppercase();
            if !matches!(
                upper.as_str(),
                "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
            ) {
                return Err(Error::msg(format!(
                    "Invalid RBAC pattern '{pattern}': unsupported HTTP method '{method}'"
                )));
            }
            (Some(upper), rest)
        } else {
            (None, pattern)
        };

        if !path_pattern.starts_with('/') {
            return Err(Error::msg(format!(
                "Invalid RBAC pattern '{pattern}': path must start with '/'"
            )));
        }
        if path_pattern.contains(';')
            || path_pattern
                .as_bytes()
                .windows(3)
                .any(|w| w.eq_ignore_ascii_case(b"%3b"))
        {
            return Err(Error::msg(format!(
                "Invalid RBAC pattern '{pattern}': matrix parameter ';' is not permitted"
            )));
        }
        if path_pattern[..path_pattern.len().saturating_sub(1)].contains('*') {
            return Err(Error::msg(format!(
                "Invalid RBAC pattern '{pattern}': wildcard '*' is only permitted as a trailing suffix"
            )));
        }

        Ok((method_opt, path_pattern))
    }

    /// Compiles raw string patterns from the `[Server.rbac]` table.
    ///
    /// Keys may optionally carry an HTTP method prefix (e.g. `"GET /users/*"` or
    /// `"DELETE /users/*"`). Keys whose path ends with `*` are treated as prefix
    /// matches; other keys are treated as exact path matches (trailing-slash normalized).
    ///
    /// # Errors
    ///
    /// Returns an error if any RBAC pattern is empty, uses an unsupported HTTP method,
    /// does not start with `'/'`, contains matrix parameters (`;` / `%3b`), or places
    /// `*` anywhere other than the trailing suffix.
    pub fn from_raw(raw: &HashMap<String, Vec<UserRole>>) -> Result<Self, Error> {
        let mut exact = HashMap::new();
        let mut prefix = Vec::new();
        let mut method_exact: HashMap<String, HashMap<String, Vec<UserRole>>> = HashMap::new();
        let mut method_prefix: HashMap<String, Vec<(String, Vec<UserRole>)>> = HashMap::new();

        for (pattern, roles) in raw {
            let (method_opt, path_pattern) = Self::parse_rbac_key(pattern)?;
            match (method_opt, path_pattern.ends_with('*')) {
                (Some(method), true) => {
                    let pfx = &path_pattern[..path_pattern.len() - 1];
                    method_prefix
                        .entry(method)
                        .or_default()
                        .push((pfx.to_string(), roles.clone()));
                }
                (Some(method), false) => {
                    let normalized = Self::normalize_exact_key(path_pattern).to_string();
                    method_exact
                        .entry(method)
                        .or_default()
                        .insert(normalized, roles.clone());
                }
                (None, true) => {
                    let pfx = &path_pattern[..path_pattern.len() - 1];
                    prefix.push((pfx.to_string(), roles.clone()));
                }
                (None, false) => {
                    let normalized = Self::normalize_exact_key(path_pattern).to_string();
                    exact.insert(normalized, roles.clone());
                }
            }
        }

        // Sort descending by prefix length: most specific prefix wins
        prefix.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        for list in method_prefix.values_mut() {
            list.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        }

        Ok(Self {
            exact,
            prefix,
            method_exact,
            method_prefix,
        })
    }

    /// Returns `true` if no RBAC rules are compiled.
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.prefix.is_empty()
            && self.method_exact.is_empty()
            && self.method_prefix.is_empty()
    }

    /// Matches an HTTP `(method, path)` pair against compiled RBAC rules.
    ///
    /// Precedence:
    /// 1. Method-specific exact match (`"GET /users"`).
    /// 2. Method-agnostic exact match (`"/users"`).
    /// 3. Longest prefix match across `"METHOD /prefix*"` and `"/prefix*"`
    ///    (with method-specific rules breaking ties at equal prefix length).
    ///
    /// Returns `None` if no rule matched (callers enforce fail-closed `403`).
    pub fn match_request<'a>(&'a self, method: &str, path: &str) -> Option<&'a [UserRole]> {
        let exact_key = Self::normalize_exact_key(path);
        if let Some(method_map) = self.method_exact.get(method)
            && let Some(roles) = method_map.get(exact_key)
        {
            return Some(roles.as_slice());
        }
        if let Some(roles) = self.exact.get(exact_key) {
            return Some(roles.as_slice());
        }

        let method_match = self.method_prefix.get(method).and_then(|prefixes| {
            prefixes
                .iter()
                .find(|(pfx, _)| path.starts_with(pfx))
                .map(|(pfx, roles)| (pfx.len(), roles.as_slice()))
        });
        let global_match = self
            .prefix
            .iter()
            .find(|(pfx, _)| path.starts_with(pfx))
            .map(|(pfx, roles)| (pfx.len(), roles.as_slice()));

        match (method_match, global_match) {
            (Some((m_len, m_roles)), Some((g_len, g_roles))) => {
                if m_len >= g_len {
                    Some(m_roles)
                } else {
                    Some(g_roles)
                }
            }
            (Some((_, m_roles)), None) => Some(m_roles),
            (None, Some((_, g_roles))) => Some(g_roles),
            (None, None) => None,
        }
    }

    /// Matches a request path against method-agnostic exact and prefix RBAC rules.
    ///
    /// Exact matches take precedence over prefix matches. Trailing slashes on
    /// exact paths are normalized (so `/api/Admin/` matches `/api/Admin`).
    /// Returns `Some(&[UserRole])` if a rule matched, or `None` if no rule matched.
    pub fn match_path<'a>(&'a self, path: &str) -> Option<&'a [UserRole]> {
        let exact_key = Self::normalize_exact_key(path);
        if let Some(roles) = self.exact.get(exact_key) {
            return Some(roles.as_slice());
        }
        for (pfx, roles) in &self.prefix {
            if path.starts_with(pfx) {
                return Some(roles.as_slice());
            }
        }
        None
    }
}

impl Layers {
    /// Validates the order of middleware layers in `enabled`.
    fn validate_middleware_order(&self) -> Result<(), Error> {
        // Rule 1: TraceId (if present) must be first
        if let Some(idx) = self.enabled.iter().position(|l| l == "TraceId")
            && idx != 0 {
                return Err(Error::msg(
                    "TraceId layer must be FIRST (outermost) in [Server.Layers].enabled to capture all requests."
                ));
            }

        // Rule 2: Inspection must come AFTER Decompression
        if let Some(insp_idx) = self.enabled.iter().position(|l| l == "Inspection")
            && let Some(decomp_idx) = self.enabled.iter().position(|l| l == "Decompression")
                && insp_idx < decomp_idx {
                    return Err(Error::msg(
                        format!(
                            "Inspection (at index {}) must come AFTER Decompression (at index {}). Otherwise the WAF inspects compressed bytes!",
                            insp_idx, decomp_idx
                        )
                    ));
                }

        // Rule 3: Rbac (if present alongside JwtAuth/JWT) must come AFTER JwtAuth so roles are populated
        if let Some(rbac_idx) = self.enabled.iter().position(|l| l.eq_ignore_ascii_case("Rbac"))
            && let Some(jwt_idx) = self
                .enabled
                .iter()
                .position(|l| l.eq_ignore_ascii_case("JwtAuth") || l.eq_ignore_ascii_case("JWT"))
            && rbac_idx < jwt_idx
        {
            return Err(Error::msg(format!(
                "Rbac (at index {rbac_idx}) must come AFTER JwtAuth (at index {jwt_idx}) so JWT claims are verified before role enforcement."
            )));
        }

        // Rule 4: Cache must come AFTER security, auth, RBAC, CORS, and compression layers
        if let Some(cache_idx) = self.enabled.iter().position(|l| l.eq_ignore_ascii_case("Cache")) {
            for (idx, layer_name) in self.enabled.iter().enumerate() {
                let must_precede_cache = matches!(
                    layer_name.as_str(),
                    "IpFilter"
                        | "PathSanitizer"
                        | "NormalizePath"
                        | "Decompression"
                        | "MaxPayload"
                        | "Inspection"
                        | "Cors"
                        | "RateLimiter:Simple"
                        | "RateLimiter:TokenBucket"
                        | "Compression"
                ) || layer_name.eq_ignore_ascii_case("JwtAuth")
                    || layer_name.eq_ignore_ascii_case("JWT")
                    || layer_name.eq_ignore_ascii_case("Rbac");

                if must_precede_cache && cache_idx < idx {
                    return Err(Error::msg(format!(
                        "Cache (at index {cache_idx}) must come AFTER {layer_name} (at index {idx}) so security, RBAC, CORS, and compression run in the proper order."
                    )));
                }
            }
        }

        Ok(())
    }

    /// Maps the enabled layer names to their corresponding [`MiddlewareLayer`] variants.
    ///
    /// Each string in [`Layers::enabled`] is matched against known layer names.
    /// Layers that require configuration (e.g. `"MaxPayload"`, `"Delay"`) look up
    /// their sibling TOML section and fail with a descriptive error if it is missing.
    ///
    /// # Errors
    ///
    /// Returns an error if an unknown layer name is encountered or if a required
    /// configuration section is absent, or if the layer order is invalid.
    pub fn build_middleware_layers(&self, server_name: &str) -> Result<Vec<MiddlewareLayer>, Error> {
        self.build_middleware_layers_internal(server_name, true)
    }

    fn build_middleware_layers_internal(
        &self,
        server_name: &str,
        load_keys_from_disk: bool,
    ) -> Result<Vec<MiddlewareLayer>, Error> {
        self.validate_middleware_order()?;

        let mut layers: Vec<MiddlewareLayer> = self
            .enabled
            .iter()
            .map(|name| match name.as_str() {
                // New case for MaxPayload
                "MaxPayload" => self
                    .max_payload_config
                    .as_ref()
                    .map(|c| MiddlewareLayer::MaxPayload(c.max_bytes))
                    .context("Layer 'MaxPayload' enabled but [Server.Layers.MaxPayload] section is missing"),
                "TraceId" => Ok(MiddlewareLayer::TraceId),
                "Timing" => Ok(MiddlewareLayer::Timing),
                "Counter" => Ok(MiddlewareLayer::Counter),
                "Logger" => Ok(MiddlewareLayer::Logger),
                "PathSanitizer" | "NormalizePath" => Ok(MiddlewareLayer::PathSanitizer),
                "Inspection" => Ok(MiddlewareLayer::Inspection),
                "Rbac" | "RBAC" => Ok(MiddlewareLayer::Rbac),
                "Compression" => Ok(MiddlewareLayer::Compression),
                "Decompression" => self
                    .decompression_config
                    .as_ref()
                    .map(|c| MiddlewareLayer::Decompression(c.max_decompressed_bytes))
                    .context("Layer 'Decompression' enabled but [Server.Layers.Decompression] section is missing"),
                "Delay" => self
                    .delay_config
                    .as_ref()
                    .map(|c| MiddlewareLayer::Delay(c.delay_micros))
                    .context("Missing [Layers.Delay]"),
                "JwtAuth" | "JWT" => {
                    let c = self
                        .jwt_config
                        .as_ref()
                        .ok_or_else(|| {
                            Error::msg(format!(
                                "{}: Missing [Server.Layers.JWT] section for JwtAuth layer",
                                server_name
                            ))
                        })?;
                    if c.jwt_public_keys.is_empty()
                        || c.jwt_public_keys.iter().any(|k| k.trim().is_empty())
                    {
                        return Err(Error::msg(format!(
                            "{}: Layer 'JwtAuth': jwt_public_keys must not be empty",
                            server_name
                        )));
                    }
                    if c.expected_issuer.split(',').all(|s| s.trim().is_empty()) {
                        return Err(Error::msg(format!(
                            "{}: Layer 'JwtAuth': expected_issuer must not be empty",
                            server_name
                        )));
                    }
                    if c.expected_audience.split(',').all(|s| s.trim().is_empty()) {
                        return Err(Error::msg(format!(
                            "{}: Layer 'JwtAuth': expected_audience must not be empty",
                            server_name
                        )));
                    }
                    if load_keys_from_disk {
                        // Validate decoding keys can actually be loaded
                        common::load_decoding_keys(&c.jwt_public_keys)?;
                    }
                    Ok(MiddlewareLayer::JwtAuth(c.clone()))
                }
                "ConcurrencyLimit" => {
                    let c = self
                        .concurrency_limit_config
                        .as_ref()
                        .context("Missing [Layers.ConcurrencyLimit]")?;
                    if c.max_concurrent_requests == 0 {
                        return Err(Error::msg(format!(
                            "{}: Layer 'ConcurrencyLimit': max_concurrent_requests must be greater than 0",
                            server_name
                        )));
                    }
                    Ok(MiddlewareLayer::ConcurrencyLimit(c.clone()))
                }
                "Cors" => {
                    let c = self
                        .cors_config
                        .as_ref()
                        .context("Missing [Layers.Cors]")?;
                    let has_wildcard = c.allowed_origins.iter().any(|o| o == "*")
                        || c.allowed_methods.iter().any(|m| m == "*")
                        || c.allowed_headers.iter().any(|h| h == "*");
                    if c.allow_credentials && has_wildcard {
                        return Err(Error::msg(format!(
                            "{}: Layer 'Cors': allow_credentials cannot be true when allowed_origins, allowed_methods, or allowed_headers contains wildcard '*' (violates CORS specification and causes panic in tower-http)",
                            server_name
                        )));
                    }
                    Ok(MiddlewareLayer::Cors(c.clone()))
                }
                "SecurityHeaders" => self
                    .security_headers_config
                    .as_ref()
                    .map(|c| MiddlewareLayer::SecurityHeaders(c.clone()))
                    .context("Layer 'SecurityHeaders' enabled but [Server.Layers.SecurityHeaders] section is missing"),
                "RateLimiter:Simple" => {
                    let c = self
                        .rate_limiter_config
                        .as_ref()
                        .context("Missing [Layers.RateLimiter]")?;
                    if c.requests_per_second == 0 {
                        return Err(Error::msg(format!(
                            "{}: Layer 'RateLimiter:Simple': requests_per_second must be greater than 0",
                            server_name
                        )));
                    }
                    Ok(MiddlewareLayer::RateLimiter(RateLimiter::Simple(c.clone())))
                }
                "RateLimiter:TokenBucket" => {
                    let c = self
                        .token_bucket_config
                        .as_ref()
                        .context("Missing [Layers.TokenBucketRateLimiter]")?;
                    if c.max_capacity == 0 || c.refill == 0 || c.duration_micros == 0 {
                        return Err(Error::msg(format!(
                            "{}: Layer 'RateLimiter:TokenBucket': max_capacity, refill, and duration_micros must all be greater than 0",
                            server_name
                        )));
                    }
                    Ok(MiddlewareLayer::RateLimiter(RateLimiter::TokenBucket(c.clone())))
                }
                "AltSvc" => Ok(MiddlewareLayer::AltSvc),
                "IpFilter" => {
                    let c = self
                        .ip_filter_config
                        .as_ref()
                        .context("Layer 'IpFilter' enabled but [Server.Layers.IpFilter] section is missing")?;
                    // Eagerly validate all CIDR entries during startup / SIGHUP reload
                    for cidr_str in &c.allow_cidrs {
                        crate::middleware::IpCidr::parse(cidr_str).map_err(|e| {
                            Error::msg(format!(
                                "{}: Layer 'IpFilter' invalid allow_cidrs entry '{}': {}",
                                server_name, cidr_str, e
                            ))
                        })?;
                    }
                    for cidr_str in &c.deny_cidrs {
                        crate::middleware::IpCidr::parse(cidr_str).map_err(|e| {
                            Error::msg(format!(
                                "{}: Layer 'IpFilter' invalid deny_cidrs entry '{}': {}",
                                server_name, cidr_str, e
                            ))
                        })?;
                    }
                    Ok(MiddlewareLayer::IpFilter(c.clone()))
                }
                "Cache" | "cache" => {
                    let c = self
                        .cache_config
                        .as_ref()
                        .context("Layer 'Cache' enabled but [Server.Layers.Cache] section is missing")?;
                    let compiled = CompiledCacheConfig::from_raw(c, server_name)?;
                    Ok(MiddlewareLayer::Cache(Arc::new(compiled)))
                }
                other => Err(Error::msg(format!("Unknown layer type: {}", other))),
            })
            .collect::<Result<_, _>>()?;

        // Position SecurityHeaders: If SecurityHeaders was not explicitly enabled in the list,
        // we insert it near the top (outermost layer) so that all short-circuit responses
        // (401, 403, 429, 503, etc.) carry standard security headers.
        if !self.enabled.iter().any(|n| n == "SecurityHeaders") {
            let insert_idx = layers
                .iter()
                .position(|l| !matches!(l, MiddlewareLayer::TraceId | MiddlewareLayer::Logger | MiddlewareLayer::Timing | MiddlewareLayer::Counter))
                .unwrap_or(0);
            layers.insert(
                insert_idx,
                MiddlewareLayer::SecurityHeaders(
                    self.security_headers_config.clone().unwrap_or_default(),
                ),
            );
        }

        Ok(layers)
    }
}

// --- ServerConfig Methods ---

impl ServerConfig {
    /// Maps a client-provided OID suffix to an internal [`UserRole`].
    ///
    /// Falls back to `UserRole::guest()` if the suffix is not in the
    /// [`oid_mapping`](ServerConfig::oid_mapping) table.
    pub fn map_oid_to_role(&self, suffix: &str) -> UserRole {
        self.oid_mapping
            .get(suffix)
            .cloned()
            .unwrap_or_else(UserRole::guest)
    }
}

// --- Helper function for Main (Backward Compatibility) ---

/// Convenience wrapper around [`Config::init`].
///
/// Provided for backward compatibility with older calling code in `main()`.
pub fn get_configuration(config_file: &str) -> Result<Arc<Config>, Error> {
    Config::init(config_file)
}


#[cfg(test)]
mod tests;
