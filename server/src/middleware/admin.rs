//! # Admin & Telemetry Service (`ServiceType::Admin` & `RouteBackendType::Admin`)
//!
//! Provides a generic, application-agnostic administrative and observability endpoint
//! for `praeco-rs` inspired by Traefik's `api@internal` and Envoy's admin interface.
//!
//! Can be mounted in two ways:
//! 1. **Standalone Server (`service = "Admin"`)**: Dedicated local/internal port (e.g. `127.0.0.1:9090`)
//!    for Prometheus scraping (`/metrics`), health probes (`/healthz`), and JSON status (`/status`).
//! 2. **Internal Router Backend (`backend_type = "admin"`)**: Mounted under any custom path prefix
//!    (e.g. `[Server.ReverseRoutes."/api/GetPraecoStatus"]`) inside an existing `ServiceType::Router`
//!    instance, inheriting that server's TLS/SNI tunnel, JWT/mTLS authentication, and RBAC rules.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Uri, header};
use serde::Serialize;
use tower::Service;

use crate::{
    ServiceRespBody, SrvBody, SrvError,
    configuration::{Config, RouteBackendType, ServerConfig},
    middleware::router::circuit_breaker::CircuitState,
};

static PROCESS_START: OnceLock<Instant> = OnceLock::new();

/// Initializes the process start timestamp for uptime reporting.
pub fn init_process_start_time() {
    let _ = PROCESS_START.set(Instant::now());
}

fn uptime_seconds() -> u64 {
    PROCESS_START
        .get_or_init(Instant::now)
        .elapsed()
        .as_secs()
}

/// Top-level JSON status response returned by the Admin endpoint.
#[derive(Debug, Clone, Serialize)]
pub struct AdminStatusResponse {
    pub status: &'static str,
    pub uptime_seconds: u64,
    pub timestamp_unix: u64,
    pub summary: AdminSummary,
    pub cache: AdminCacheStatus,
    pub servers: Vec<AdminServerStatus>,
}

/// Process-wide W-TinyLFU HTTP response cache configuration, occupancy, and aggregated counters.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AdminCacheStatus {
    /// Whether the process-wide HTTP response cache is enabled.
    pub enabled: bool,
    /// Approximate number of entries currently stored in the shared W-TinyLFU cache.
    pub entries: u64,
    /// Approximate byte weight currently held by the shared W-TinyLFU cache.
    pub bytes_used: u64,
    /// Configured maximum RAM byte budget across all cached responses.
    pub max_bytes: u64,
    /// Configured default TTL in seconds when a rule omits `ttl_seconds`.
    pub default_ttl_seconds: u64,
    /// Configured global maximum body size in bytes eligible for caching.
    pub max_entry_bytes: usize,
    /// Configured global maximum request body size in bytes hashed for `POST` RPC caching.
    pub max_request_body_bytes: usize,
    /// Whether `Cache-Control` / `Pragma` directives are honored by default.
    pub respect_cache_control: bool,
    /// Whether `x-praeco-cache` and `age` response headers are attached by default.
    pub expose_cache_header: bool,
    /// Aggregated cache hits across all reported servers.
    pub total_hits: u64,
    /// Aggregated cache misses across all reported servers.
    pub total_misses: u64,
    /// Aggregated Singleflight-coalesced requests across all reported servers.
    pub total_coalesced: u64,
    /// Aggregated cache bypasses across all reported servers.
    pub total_bypasses: u64,
    /// Aggregated declarative cache namespace invalidations triggered across all reported servers.
    pub total_invalidations: u64,
    /// Aggregated L2 cache hits served across all reported servers.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub total_hits_l2: u64,
    /// Aggregated L2 cache misses observed across all reported servers.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub total_misses_l2: u64,
    /// Aggregated L2 fail-open errors/unavailabilities observed across all reported servers.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub total_errors_l2: u64,
    /// Aggregated L2 asynchronous writes dropped due to open circuit, budget, or backpressure.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub total_writes_dropped_l2: u64,
    /// Live distributed Dragonfly/Redis L2 backend telemetry (`QueueStats`, `HealthState`, circuit breaker).
    #[cfg(feature = "cache-l2-dragonfly")]
    pub l2: AdminCacheL2Status,
}

/// Bounded asynchronous L2 writer mailbox and byte-budget telemetry.
#[cfg(feature = "cache-l2-dragonfly")]
#[derive(Debug, Clone, Default, Serialize)]
pub struct AdminL2WriterQueueStatus {
    /// Current queued messages in `L2WriterActor`.
    pub len: usize,
    /// Maximum configured mailbox capacity (`write_queue_capacity`).
    pub capacity: usize,
    /// Currently reserved bytes in `L2WriteBudget`.
    pub bytes_used: usize,
    /// Configured maximum byte budget (`max_write_queue_bytes`).
    pub max_bytes: usize,
    /// Total L2 writes dropped due to open circuit, budget exhaustion, or mailbox backpressure.
    pub writes_dropped: u64,
}

/// Distributed Dragonfly/Redis L2 cache status snapshot (credentials redacted per `K-10`).
#[cfg(feature = "cache-l2-dragonfly")]
#[derive(Debug, Clone, Serialize)]
pub struct AdminCacheL2Status {
    /// Whether an L2 cache backend is currently active on [`crate::SharedResponseCache`].
    pub enabled: bool,
    /// Credential- and query-redacted Dragonfly/Redis endpoint URI.
    pub endpoint_redacted: Option<String>,
    /// Current L2 circuit-breaker state (`"Disabled"`, `"Closed"`, `"HalfOpen"`, `"Open"`).
    pub circuit_state: &'static str,
    /// Numeric L2 circuit-breaker state for Prometheus `praeco_cache_l2_state`.
    #[serde(skip)]
    pub(crate) circuit_state_code: u8,
    /// Bounded asynchronous writer queue and byte-budget telemetry.
    pub writer_queue: AdminL2WriterQueueStatus,
    /// Whether the Pub/Sub invalidation listener task is connected.
    pub invalidation_connected: bool,
    /// Aggregated `otp-actor` supervision health (`"ok"`, `"degraded"`, `"unavailable"`, `"disabled"`).
    pub actor_health: &'static str,
}

#[cfg(feature = "cache-l2-dragonfly")]
impl Default for AdminCacheL2Status {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint_redacted: None,
            circuit_state: crate::middleware::cache::l2::L2CircuitState::Disabled.as_str(),
            circuit_state_code: crate::middleware::cache::l2::L2CircuitState::Disabled
                .prometheus_code(),
            writer_queue: AdminL2WriterQueueStatus::default(),
            invalidation_connected: false,
            actor_health: "disabled",
        }
    }
}

/// Aggregated health, traffic, security & circuit-breaker counters across all configured servers.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AdminSummary {
    pub total_servers: usize,
    pub total_routes: usize,
    pub total_upstreams: usize,
    pub healthy_upstreams: usize,
    pub open_circuits: usize,
    pub half_open_circuits: usize,
    pub active_connections: usize,
    pub active_server_connections: usize,
    pub total_rejected_connections: u64,
    pub total_requests: u64,
    pub total_upstream_requests: u64,
    pub total_upstream_failures: u64,
    pub total_circuit_trips: u64,
    pub total_failover_retries: u64,
    pub total_blocked_requests: u64,
    pub total_responses_5xx: u64,
    pub total_tls_handshakes_pqc: u64,
    pub total_tls_handshakes_classical: u64,
    pub total_tls_handshakes_resumed: u64,
    pub revoked_jwt_tokens: usize,
}

/// Per-server edge traffic, connection, latency & security/WAF block counters (Package 2).
#[derive(Debug, Clone, Default, Serialize)]
pub struct AdminServerTrafficSecurity {
    pub total_requests: u64,
    pub active_connections: usize,
    pub connections_rejected_global: u64,
    pub connections_rejected_ip: u64,
    pub blocked_ip_filter: u64,
    pub blocked_inspection: u64,
    pub blocked_path_sanitizer: u64,
    pub blocked_jwt_auth: u64,
    pub blocked_auth_rbac: u64,
    pub rate_limited: u64,
    pub concurrency_limited: u64,
    pub payload_too_large: u64,
    pub decompression_limit_exceeded: u64,
    pub responses_2xx: u64,
    pub responses_3xx: u64,
    pub responses_4xx: u64,
    pub responses_5xx: u64,
    pub last_response_ms: u64,
    pub ema_response_ms: u64,
    pub tls_handshakes_pqc: u64,
    pub tls_handshakes_classical: u64,
    pub tls_handshakes_resumed: u64,
}

/// Per-server PKI, TLS leaf certificate & mTLS CRL expiration status (Package 3).
#[derive(Debug, Clone, Default, Serialize)]
pub struct AdminServerPkiStatus {
    pub server_cert_valid_until_unix: Option<i64>,
    pub server_cert_days_remaining: Option<i64>,
    pub crl_next_update_unix: Option<i64>,
    pub crl_expired: Option<bool>,
    pub crl_revoked_certs_count: usize,
}

/// Per-server HTTP response cache configuration and request outcome counters.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AdminServerCacheStatus {
    /// Whether caching is active for this server (both global cache and `"Cache"` layer enabled).
    pub enabled: bool,
    /// Effective cache namespace for this server (`None` when `"Cache"` layer is not enabled).
    pub namespace: Option<String>,
    /// Number of configured rules under `[Server.Layers.Cache.rules]`.
    pub rules_count: usize,
    /// Number of configured mutation invalidation rules under `[Server.Layers.Cache.invalidations]`.
    pub invalidations_rules_count: usize,
    /// Total cache hits recorded for this server.
    pub hits: u64,
    /// Total cache misses recorded for this server.
    pub misses: u64,
    /// Total Singleflight-coalesced requests recorded for this server.
    pub coalesced: u64,
    /// Total cache bypasses recorded for this server.
    pub bypasses: u64,
    /// Total declarative cache namespace invalidation events triggered on this server.
    pub invalidations: u64,
    /// Total L2 cache hits served for this server.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub hits_l2: u64,
    /// Total L2 cache misses observed for this server.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub misses_l2: u64,
    /// Total L2 fail-open errors/unavailabilities observed for this server.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub errors_l2: u64,
    /// Total L2 asynchronous write attempts dropped for this server.
    #[cfg(feature = "cache-l2-dragonfly")]
    pub writes_dropped_l2: u64,
}

/// Per-server configuration and runtime routing status.
#[derive(Debug, Clone, Serialize)]
pub struct AdminServerStatus {
    pub name: String,
    pub protocol: String,
    pub service: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_handler: Option<String>,
    pub authentication: String,
    pub listen: String,
    pub enabled_layers: Vec<String>,
    pub traffic_and_security: AdminServerTrafficSecurity,
    pub cache: AdminServerCacheStatus,
    pub pki: AdminServerPkiStatus,
    pub routes: Vec<AdminRouteStatus>,
}

/// Per-route load-balancing and circuit-breaker configuration + upstream states.
#[derive(Debug, Clone, Serialize)]
pub struct AdminRouteStatus {
    pub prefix: String,
    pub backend_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    pub strategy: String,
    pub cooldown_seconds: u64,
    pub max_retries: usize,
    pub failure_threshold: usize,
    pub max_retry_buffer_bytes: usize,
    pub active_health_check_interval: u64,
    pub failover_retries: u64,
    pub upstreams: Vec<AdminUpstreamStatus>,
}

/// Live atomic state and telemetry of a single upstream backend node (Package 1).
#[derive(Debug, Clone, Serialize)]
pub struct AdminUpstreamStatus {
    pub uri: String,
    pub circuit_state: &'static str,
    pub is_alive: bool,
    pub is_available: bool,
    pub active_connections: usize,
    pub total_requests: u64,
    pub total_failures: u64,
    pub circuit_trips: u64,
    pub failover_retries: u64,
    pub last_response_ms: u64,
    pub ema_response_ms: u64,
    pub consecutive_failures: usize,
    pub last_failure_time: u64,
    pub cooldown_remaining_secs: u64,
    pub half_open_probe_in_flight: bool,
    pub health_score: usize,
}

/// Collects a lock-free snapshot of all enabled servers, routes, and upstream circuit breakers.
pub fn collect_admin_status(fallback_server: Option<&ServerConfig>) -> AdminStatusResponse {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let now_unix_i64 = now_unix as i64;

    let global_cfg = Config::try_global();
    let servers_refs: Vec<&ServerConfig> = if let Some(ref cfg) = global_cfg {
        cfg.servers.iter().filter(|s| s.enabled).collect()
    } else if let Some(srv) = fallback_server {
        vec![srv]
    } else {
        Vec::new()
    };

    let revoked_jwt_tokens = crate::middleware::jwt::get_jwt_revocation_store().len();
    let shared_cache = crate::middleware::cache::global_response_cache();
    let shared_cache_cfg = shared_cache.config();
    let mut total_cache_hits: u64 = 0;
    let mut total_cache_misses: u64 = 0;
    let mut total_cache_coalesced: u64 = 0;
    let mut total_cache_bypasses: u64 = 0;
    let mut total_cache_invalidations: u64 = 0;
    #[cfg(feature = "cache-l2-dragonfly")]
    let mut total_cache_hits_l2: u64 = 0;
    #[cfg(feature = "cache-l2-dragonfly")]
    let mut total_cache_misses_l2: u64 = 0;
    #[cfg(feature = "cache-l2-dragonfly")]
    let mut total_cache_errors_l2: u64 = 0;
    #[cfg(feature = "cache-l2-dragonfly")]
    let mut total_cache_writes_dropped_l2: u64 = 0;

    let mut summary = AdminSummary {
        total_servers: servers_refs.len(),
        revoked_jwt_tokens,
        ..Default::default()
    };
    let mut servers = Vec::with_capacity(servers_refs.len());

    for srv in servers_refs {
        let listen = if let Some(ref tunnel) = srv.tunnel {
            format!("tunnel://{} ({})", tunnel.sni_domain, tunnel.target_url)
        } else {
            format!(
                "{}:{}",
                srv.ip.as_deref().unwrap_or("0.0.0.0"),
                srv.port.unwrap_or(0)
            )
        };

        // Package 2: Per-server edge traffic, connection, latency & security counters
        let srv_metrics = crate::configuration::ServerMetrics::for_server(&srv.name);
        let ord = std::sync::atomic::Ordering::Relaxed;
        let srv_total_reqs = srv_metrics.total_requests.load(ord);
        let srv_active_conns = srv_metrics.active_connections.load(ord);
        let srv_rej_global = srv_metrics.connections_rejected_global.load(ord);
        let srv_rej_ip = srv_metrics.connections_rejected_ip.load(ord);
        let srv_blocked_ip = srv_metrics.blocked_ip_filter.load(ord);
        let srv_blocked_insp = srv_metrics.blocked_inspection.load(ord);
        let srv_blocked_path = srv_metrics.blocked_path_sanitizer.load(ord);
        let srv_blocked_jwt = srv_metrics.blocked_jwt_auth.load(ord);
        let srv_blocked_rbac = srv_metrics.blocked_auth_rbac.load(ord);
        let srv_rate_limited = srv_metrics.rate_limited.load(ord);
        let srv_concurrency_limited = srv_metrics.concurrency_limited.load(ord);
        let srv_payload_too_large = srv_metrics.payload_too_large.load(ord);
        let srv_decompression_limit = srv_metrics.decompression_limit_exceeded.load(ord);
        let srv_resp_2xx = srv_metrics.responses_2xx.load(ord);
        let srv_resp_3xx = srv_metrics.responses_3xx.load(ord);
        let srv_resp_4xx = srv_metrics.responses_4xx.load(ord);
        let srv_resp_5xx = srv_metrics.responses_5xx.load(ord);
        let srv_last_ms = srv_metrics.last_response_ms.load(ord);
        let srv_ema_ms = srv_metrics.ema_response_ms.load(ord);
        let srv_tls_pqc = srv_metrics.tls_handshakes_pqc.load(ord);
        let srv_tls_classical = srv_metrics.tls_handshakes_classical.load(ord);
        let srv_tls_resumed = srv_metrics.tls_handshakes_resumed.load(ord);
        let srv_cache_hits = srv_metrics.cache_hits.load(ord);
        let srv_cache_misses = srv_metrics.cache_misses.load(ord);
        let srv_cache_coalesced = srv_metrics.cache_coalesced.load(ord);
        let srv_cache_bypasses = srv_metrics.cache_bypasses.load(ord);
        let srv_cache_invalidations = srv_metrics.cache_invalidations.load(ord);
        #[cfg(feature = "cache-l2-dragonfly")]
        let (srv_cache_hits_l2, srv_cache_misses_l2, srv_cache_errors_l2, srv_cache_dropped_l2) = {
            let h2 = srv_metrics.cache_l2_hits.load(ord);
            let m2 = srv_metrics.cache_l2_misses.load(ord);
            let e2 = srv_metrics.cache_l2_errors.load(ord);
            let d2 = srv_metrics.cache_l2_writes_dropped.load(ord);
            total_cache_hits_l2 += h2;
            total_cache_misses_l2 += m2;
            total_cache_errors_l2 += e2;
            total_cache_writes_dropped_l2 += d2;
            (h2, m2, e2, d2)
        };

        total_cache_hits += srv_cache_hits;
        total_cache_misses += srv_cache_misses;
        total_cache_coalesced += srv_cache_coalesced;
        total_cache_bypasses += srv_cache_bypasses;
        total_cache_invalidations += srv_cache_invalidations;

        let layer_cache_enabled = srv.layers.enabled.iter().any(|l| l == "Cache");
        let srv_cache = AdminServerCacheStatus {
            enabled: shared_cache_cfg.enabled && layer_cache_enabled,
            namespace: if layer_cache_enabled {
                srv.layers
                    .cache_config
                    .as_ref()
                    .and_then(|c| c.namespace.clone())
                    .or_else(|| Some(srv.name.clone()))
            } else {
                None
            },
            rules_count: srv.layers.cache_config.as_ref().map_or(0, |c| c.rules.len()),
            invalidations_rules_count: srv
                .layers
                .cache_config
                .as_ref()
                .map_or(0, |c| c.invalidations.len()),
            hits: srv_cache_hits,
            misses: srv_cache_misses,
            coalesced: srv_cache_coalesced,
            bypasses: srv_cache_bypasses,
            invalidations: srv_cache_invalidations,
            #[cfg(feature = "cache-l2-dragonfly")]
            hits_l2: srv_cache_hits_l2,
            #[cfg(feature = "cache-l2-dragonfly")]
            misses_l2: srv_cache_misses_l2,
            #[cfg(feature = "cache-l2-dragonfly")]
            errors_l2: srv_cache_errors_l2,
            #[cfg(feature = "cache-l2-dragonfly")]
            writes_dropped_l2: srv_cache_dropped_l2,
        };

        summary.total_requests += srv_total_reqs;
        summary.active_server_connections += srv_active_conns;
        summary.total_rejected_connections += srv_rej_global + srv_rej_ip;
        summary.total_responses_5xx += srv_resp_5xx;
        summary.total_tls_handshakes_pqc += srv_tls_pqc;
        summary.total_tls_handshakes_classical += srv_tls_classical;
        summary.total_tls_handshakes_resumed += srv_tls_resumed;
        summary.total_blocked_requests += srv_blocked_ip
            + srv_blocked_insp
            + srv_blocked_path
            + srv_blocked_jwt
            + srv_blocked_rbac
            + srv_rate_limited
            + srv_concurrency_limited
            + srv_payload_too_large
            + srv_decompression_limit;

        let traffic_and_security = AdminServerTrafficSecurity {
            total_requests: srv_total_reqs,
            active_connections: srv_active_conns,
            connections_rejected_global: srv_rej_global,
            connections_rejected_ip: srv_rej_ip,
            blocked_ip_filter: srv_blocked_ip,
            blocked_inspection: srv_blocked_insp,
            blocked_path_sanitizer: srv_blocked_path,
            blocked_jwt_auth: srv_blocked_jwt,
            blocked_auth_rbac: srv_blocked_rbac,
            rate_limited: srv_rate_limited,
            concurrency_limited: srv_concurrency_limited,
            payload_too_large: srv_payload_too_large,
            decompression_limit_exceeded: srv_decompression_limit,
            responses_2xx: srv_resp_2xx,
            responses_3xx: srv_resp_3xx,
            responses_4xx: srv_resp_4xx,
            responses_5xx: srv_resp_5xx,
            last_response_ms: srv_last_ms,
            ema_response_ms: srv_ema_ms,
            tls_handshakes_pqc: srv_tls_pqc,
            tls_handshakes_classical: srv_tls_classical,
            tls_handshakes_resumed: srv_tls_resumed,
        };

        // Package 3: PKI / Certificate & CRL expiration monitoring
        let server_cert_days_remaining = srv
            .pki_info
            .server_cert_valid_until_unix
            .map(|exp| (exp - now_unix_i64) / 86_400);
        let crl_expired = srv
            .pki_info
            .crl_next_update_unix
            .map(|next_upd| now_unix_i64 > next_upd);

        let pki = AdminServerPkiStatus {
            server_cert_valid_until_unix: srv.pki_info.server_cert_valid_until_unix,
            server_cert_days_remaining,
            crl_next_update_unix: srv.pki_info.crl_next_update_unix,
            crl_expired,
            crl_revoked_certs_count: srv.pki_info.crl_revoked_certs_count,
        };

        let mut routes = Vec::new();
        for route in &srv.parsed_routes {
            if route.backend_type != RouteBackendType::Admin {
                summary.total_routes += 1;
            }
            if route.backend_type.is_local_backend() {
                let handler = match route.local_backend.as_ref() {
                    Some(crate::configuration::ParsedLocalBackend::Web { handler, .. }) => {
                        Some(handler.clone())
                    }
                    _ => None,
                };
                routes.push(AdminRouteStatus {
                    prefix: route.prefix.clone(),
                    backend_type: route.backend_type.as_str().to_string(),
                    handler,
                    strategy: "Local".to_string(),
                    cooldown_seconds: 0,
                    max_retries: 0,
                    failure_threshold: 0,
                    max_retry_buffer_bytes: 0,
                    active_health_check_interval: 0,
                    failover_retries: 0,
                    upstreams: Vec::new(),
                });
                continue;
            }
            for (sub_key, backend_type, target) in route.iter_targets() {
                let display_prefix = match sub_key {
                    Some(k) => format!("{} [target:{}]", route.prefix, k),
                    None => route.prefix.clone(),
                };
                routes.push(collect_route_target_status(
                    display_prefix,
                    backend_type,
                    target,
                    now_unix,
                    &mut summary,
                ));
            }
        }

        servers.push(AdminServerStatus {
            name: srv.name.clone(),
            protocol: format!("{:?}", srv.protocol),
            service: format!("{:?}", srv.service),
            web_handler: srv.web_handler.clone(),
            authentication: format!("{:?}", srv.authentication),
            listen,
            enabled_layers: srv.layers.enabled.clone(),
            traffic_and_security,
            cache: srv_cache,
            pki,
            routes,
        });
    }

    #[cfg(feature = "cache-l2-dragonfly")]
    let l2_status = match shared_cache.l2_backend() {
        Some(backend) => {
            let snap = backend.status_snapshot();
            AdminCacheL2Status {
                enabled: snap.enabled,
                endpoint_redacted: (!snap.endpoint_redacted.is_empty())
                    .then_some(snap.endpoint_redacted),
                circuit_state: snap.circuit_state.as_str(),
                circuit_state_code: snap.circuit_state.prometheus_code(),
                writer_queue: AdminL2WriterQueueStatus {
                    len: snap.writer_queue_len,
                    capacity: snap.writer_queue_capacity,
                    bytes_used: snap.writer_queue_bytes,
                    max_bytes: snap.writer_queue_max_bytes,
                    writes_dropped: snap.writes_dropped,
                },
                invalidation_connected: snap.invalidation_connected,
                actor_health: snap.actor_health,
            }
        }
        None => AdminCacheL2Status {
            endpoint_redacted: shared_cache_cfg
                .l2
                .as_ref()
                .map(|c| c.redacted_url())
                .filter(|s| !s.is_empty()),
            ..AdminCacheL2Status::default()
        },
    };

    let cache = AdminCacheStatus {
        enabled: shared_cache_cfg.enabled,
        entries: shared_cache.entry_count(),
        bytes_used: shared_cache.weighted_size(),
        max_bytes: shared_cache_cfg.max_bytes,
        default_ttl_seconds: shared_cache_cfg.default_ttl_seconds,
        max_entry_bytes: shared_cache_cfg.max_entry_bytes,
        max_request_body_bytes: shared_cache_cfg.max_request_body_bytes,
        respect_cache_control: shared_cache_cfg.respect_cache_control,
        expose_cache_header: shared_cache_cfg.expose_cache_header,
        total_hits: total_cache_hits,
        total_misses: total_cache_misses,
        total_coalesced: total_cache_coalesced,
        total_bypasses: total_cache_bypasses,
        total_invalidations: total_cache_invalidations,
        #[cfg(feature = "cache-l2-dragonfly")]
        total_hits_l2: total_cache_hits_l2,
        #[cfg(feature = "cache-l2-dragonfly")]
        total_misses_l2: total_cache_misses_l2,
        #[cfg(feature = "cache-l2-dragonfly")]
        total_errors_l2: total_cache_errors_l2,
        #[cfg(feature = "cache-l2-dragonfly")]
        total_writes_dropped_l2: total_cache_writes_dropped_l2,
        #[cfg(feature = "cache-l2-dragonfly")]
        l2: l2_status,
    };

    AdminStatusResponse {
        status: "ok",
        uptime_seconds: uptime_seconds(),
        timestamp_unix: now_unix,
        summary,
        cache,
        servers,
    }
}

/// Escapes a Prometheus / OpenMetrics label value (`\`, `"`, and `\n`) per exposition format rules.
fn escape_prometheus_label(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formats the current [`AdminStatusResponse`] into Prometheus / OpenMetrics text exposition format.
pub fn format_prometheus_metrics(status: &AdminStatusResponse) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("# HELP praeco_uptime_seconds Process uptime in seconds.\n");
    out.push_str("# TYPE praeco_uptime_seconds gauge\n");
    out.push_str(&format!("praeco_uptime_seconds {}\n\n", status.uptime_seconds));

    out.push_str("# HELP praeco_revoked_jwt_tokens Number of active revoked JWT tokens in the denylist.\n");
    out.push_str("# TYPE praeco_revoked_jwt_tokens gauge\n");
    out.push_str(&format!(
        "praeco_revoked_jwt_tokens {}\n\n",
        status.summary.revoked_jwt_tokens
    ));

    out.push_str("# HELP praeco_server_requests_total Total incoming HTTP/gRPC requests per server.\n");
    out.push_str("# TYPE praeco_server_requests_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        out.push_str(&format!(
            "praeco_server_requests_total{{server=\"{}\"}} {}\n",
            srv_name, srv.traffic_and_security.total_requests
        ));
    }
    out.push('\n');

    out.push_str("# HELP praeco_server_active_connections Active client connections per server.\n");
    out.push_str("# TYPE praeco_server_active_connections gauge\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        out.push_str(&format!(
            "praeco_server_active_connections{{server=\"{}\"}} {}\n",
            srv_name, srv.traffic_and_security.active_connections
        ));
    }
    out.push('\n');

    out.push_str("# HELP praeco_server_connections_rejected_total Connections rejected by connection limits.\n");
    out.push_str("# TYPE praeco_server_connections_rejected_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        out.push_str(&format!(
            "praeco_server_connections_rejected_total{{server=\"{}\",reason=\"global_limit\"}} {}\n",
            srv_name, srv.traffic_and_security.connections_rejected_global
        ));
        out.push_str(&format!(
            "praeco_server_connections_rejected_total{{server=\"{}\",reason=\"ip_limit\"}} {}\n",
            srv_name, srv.traffic_and_security.connections_rejected_ip
        ));
    }
    out.push('\n');

    out.push_str("# HELP praeco_server_blocked_requests_total Blocked requests per server by security or limit layer.\n");
    out.push_str("# TYPE praeco_server_blocked_requests_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        let ts = &srv.traffic_and_security;
        for (reason, count) in [
            ("ip_filter", ts.blocked_ip_filter),
            ("inspection", ts.blocked_inspection),
            ("path_sanitizer", ts.blocked_path_sanitizer),
            ("jwt_auth", ts.blocked_jwt_auth),
            ("auth_rbac", ts.blocked_auth_rbac),
            ("rate_limited", ts.rate_limited),
            ("concurrency_limit", ts.concurrency_limited),
            ("payload_too_large", ts.payload_too_large),
            ("decompression_limit", ts.decompression_limit_exceeded),
        ] {
            out.push_str(&format!(
                "praeco_server_blocked_requests_total{{server=\"{}\",reason=\"{}\"}} {}\n",
                srv_name, reason, count
            ));
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_server_responses_total Completed HTTP responses per server by status class.\n");
    out.push_str("# TYPE praeco_server_responses_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        let ts = &srv.traffic_and_security;
        for (status_class, count) in [
            ("2xx", ts.responses_2xx),
            ("3xx", ts.responses_3xx),
            ("4xx", ts.responses_4xx),
            ("5xx", ts.responses_5xx),
        ] {
            out.push_str(&format!(
                "praeco_server_responses_total{{server=\"{}\",status_class=\"{}\"}} {}\n",
                srv_name, status_class, count
            ));
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_server_last_response_ms Most recent observed request latency per server in milliseconds.\n");
    out.push_str("# TYPE praeco_server_last_response_ms gauge\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        out.push_str(&format!(
            "praeco_server_last_response_ms{{server=\"{}\"}} {}\n",
            srv_name, srv.traffic_and_security.last_response_ms
        ));
    }
    out.push('\n');

    out.push_str("# HELP praeco_server_ema_response_ms Exponential moving average request latency per server in milliseconds.\n");
    out.push_str("# TYPE praeco_server_ema_response_ms gauge\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        out.push_str(&format!(
            "praeco_server_ema_response_ms{{server=\"{}\"}} {}\n",
            srv_name, srv.traffic_and_security.ema_response_ms
        ));
    }
    out.push('\n');

    out.push_str("# HELP praeco_server_tls_handshakes_total Completed inbound TLS handshakes per server by key-exchange class (pqc or classical).\n");
    out.push_str("# TYPE praeco_server_tls_handshakes_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        let ts = &srv.traffic_and_security;
        out.push_str(&format!(
            "praeco_server_tls_handshakes_total{{server=\"{}\",kx_type=\"pqc\"}} {}\n",
            srv_name, ts.tls_handshakes_pqc
        ));
        out.push_str(&format!(
            "praeco_server_tls_handshakes_total{{server=\"{}\",kx_type=\"classical\"}} {}\n",
            srv_name, ts.tls_handshakes_classical
        ));
    }
    out.push('\n');

    out.push_str("# HELP praeco_server_tls_handshakes_resumed_total Completed inbound TLS handshakes using session resumption per server.\n");
    out.push_str("# TYPE praeco_server_tls_handshakes_resumed_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        out.push_str(&format!(
            "praeco_server_tls_handshakes_resumed_total{{server=\"{}\"}} {}\n",
            srv_name, srv.traffic_and_security.tls_handshakes_resumed
        ));
    }
    out.push('\n');

    out.push_str("# HELP praeco_server_cert_days_remaining Days remaining until the server TLS certificate expires.\n");
    out.push_str("# TYPE praeco_server_cert_days_remaining gauge\n");
    for srv in &status.servers {
        if let Some(days) = srv.pki.server_cert_days_remaining {
            let srv_name = escape_prometheus_label(&srv.name);
            out.push_str(&format!(
                "praeco_server_cert_days_remaining{{server=\"{}\"}} {}\n",
                srv_name, days
            ));
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_upstream_circuit_state Circuit breaker state per upstream (0=Closed, 1=Open, 2=HalfOpen).\n");
    out.push_str("# TYPE praeco_upstream_circuit_state gauge\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        for route in &srv.routes {
            let route_prefix = escape_prometheus_label(&route.prefix);
            for up in &route.upstreams {
                let up_uri = escape_prometheus_label(&up.uri);
                let state_num = match up.circuit_state {
                    "Closed" => 0,
                    "Open" => 1,
                    "HalfOpen" => 2,
                    _ => 0,
                };
                out.push_str(&format!(
                    "praeco_upstream_circuit_state{{server=\"{}\",route=\"{}\",upstream=\"{}\"}} {}\n",
                    srv_name, route_prefix, up_uri, state_num
                ));
            }
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_upstream_alive Whether the upstream node is marked alive (1=alive, 0=dead).\n");
    out.push_str("# TYPE praeco_upstream_alive gauge\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        for route in &srv.routes {
            let route_prefix = escape_prometheus_label(&route.prefix);
            for up in &route.upstreams {
                let up_uri = escape_prometheus_label(&up.uri);
                out.push_str(&format!(
                    "praeco_upstream_alive{{server=\"{}\",route=\"{}\",upstream=\"{}\"}} {}\n",
                    srv_name,
                    route_prefix,
                    up_uri,
                    if up.is_alive { 1 } else { 0 }
                ));
            }
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_upstream_active_connections Active in-flight requests to the upstream node.\n");
    out.push_str("# TYPE praeco_upstream_active_connections gauge\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        for route in &srv.routes {
            let route_prefix = escape_prometheus_label(&route.prefix);
            for up in &route.upstreams {
                let up_uri = escape_prometheus_label(&up.uri);
                out.push_str(&format!(
                    "praeco_upstream_active_connections{{server=\"{}\",route=\"{}\",upstream=\"{}\"}} {}\n",
                    srv_name, route_prefix, up_uri, up.active_connections
                ));
            }
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_upstream_requests_total Total requests dispatched to the upstream node.\n");
    out.push_str("# TYPE praeco_upstream_requests_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        for route in &srv.routes {
            let route_prefix = escape_prometheus_label(&route.prefix);
            for up in &route.upstreams {
                let up_uri = escape_prometheus_label(&up.uri);
                out.push_str(&format!(
                    "praeco_upstream_requests_total{{server=\"{}\",route=\"{}\",upstream=\"{}\"}} {}\n",
                    srv_name, route_prefix, up_uri, up.total_requests
                ));
            }
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_upstream_failures_total Total failures observed on the upstream node.\n");
    out.push_str("# TYPE praeco_upstream_failures_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        for route in &srv.routes {
            let route_prefix = escape_prometheus_label(&route.prefix);
            for up in &route.upstreams {
                let up_uri = escape_prometheus_label(&up.uri);
                out.push_str(&format!(
                    "praeco_upstream_failures_total{{server=\"{}\",route=\"{}\",upstream=\"{}\"}} {}\n",
                    srv_name, route_prefix, up_uri, up.total_failures
                ));
            }
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_upstream_circuit_trips_total Total times the upstream circuit breaker tripped to OPEN.\n");
    out.push_str("# TYPE praeco_upstream_circuit_trips_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        for route in &srv.routes {
            let route_prefix = escape_prometheus_label(&route.prefix);
            for up in &route.upstreams {
                let up_uri = escape_prometheus_label(&up.uri);
                out.push_str(&format!(
                    "praeco_upstream_circuit_trips_total{{server=\"{}\",route=\"{}\",upstream=\"{}\"}} {}\n",
                    srv_name, route_prefix, up_uri, up.circuit_trips
                ));
            }
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_upstream_ema_response_ms Exponential moving average response latency in milliseconds.\n");
    out.push_str("# TYPE praeco_upstream_ema_response_ms gauge\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        for route in &srv.routes {
            let route_prefix = escape_prometheus_label(&route.prefix);
            for up in &route.upstreams {
                let up_uri = escape_prometheus_label(&up.uri);
                out.push_str(&format!(
                    "praeco_upstream_ema_response_ms{{server=\"{}\",route=\"{}\",upstream=\"{}\"}} {}\n",
                    srv_name, route_prefix, up_uri, up.ema_response_ms
                ));
            }
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_upstream_consecutive_failures Consecutive outlier failures observed on the upstream node.\n");
    out.push_str("# TYPE praeco_upstream_consecutive_failures gauge\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        for route in &srv.routes {
            let route_prefix = escape_prometheus_label(&route.prefix);
            for up in &route.upstreams {
                let up_uri = escape_prometheus_label(&up.uri);
                out.push_str(&format!(
                    "praeco_upstream_consecutive_failures{{server=\"{}\",route=\"{}\",upstream=\"{}\"}} {}\n",
                    srv_name, route_prefix, up_uri, up.consecutive_failures
                ));
            }
        }
    }
    out.push('\n');

    out.push_str("# HELP praeco_cache_entries Approximate number of entries in the shared W-TinyLFU response cache.\n");
    out.push_str("# TYPE praeco_cache_entries gauge\n");
    out.push_str(&format!(
        "praeco_cache_entries {}\n\n",
        status.cache.entries
    ));

    out.push_str("# HELP praeco_cache_bytes_used Approximate byte weight currently held by the shared W-TinyLFU response cache.\n");
    out.push_str("# TYPE praeco_cache_bytes_used gauge\n");
    out.push_str(&format!(
        "praeco_cache_bytes_used {}\n\n",
        status.cache.bytes_used
    ));

    out.push_str("# HELP praeco_server_cache_requests_total Cacheable GET/HEAD/POST outcomes per server.\n");
    out.push_str("# TYPE praeco_server_cache_requests_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        out.push_str(&format!(
            "praeco_server_cache_requests_total{{server=\"{}\",outcome=\"hit\"}} {}\n",
            srv_name, srv.cache.hits
        ));
        #[cfg(feature = "cache-l2-dragonfly")]
        out.push_str(&format!(
            "praeco_server_cache_requests_total{{server=\"{}\",outcome=\"hit_l2\"}} {}\n",
            srv_name, srv.cache.hits_l2
        ));
        for (outcome, count) in [
            ("miss", srv.cache.misses),
            ("coalesced", srv.cache.coalesced),
            ("bypass", srv.cache.bypasses),
        ] {
            out.push_str(&format!(
                "praeco_server_cache_requests_total{{server=\"{}\",outcome=\"{}\"}} {}\n",
                srv_name, outcome, count
            ));
        }
    }
    out.push_str("\n# HELP praeco_server_cache_invalidations_total Declarative cache namespace invalidations triggered per server.\n");
    out.push_str("# TYPE praeco_server_cache_invalidations_total counter\n");
    for srv in &status.servers {
        let srv_name = escape_prometheus_label(&srv.name);
        out.push_str(&format!(
            "praeco_server_cache_invalidations_total{{server=\"{}\"}} {}\n",
            srv_name, srv.cache.invalidations
        ));
    }
    #[cfg(feature = "cache-l2-dragonfly")]
    {
        out.push_str("\n# HELP praeco_cache_l2_state Distributed Dragonfly L2 circuit breaker state (0=disabled, 1=closed, 2=half_open, 3=open).\n");
        out.push_str("# TYPE praeco_cache_l2_state gauge\n");
        out.push_str(&format!(
            "praeco_cache_l2_state {}\n\n",
            status.cache.l2.circuit_state_code
        ));

        out.push_str("# HELP praeco_cache_l2_writer_queue_len Current number of queued writes in the L2 writer actor mailbox.\n");
        out.push_str("# TYPE praeco_cache_l2_writer_queue_len gauge\n");
        out.push_str(&format!(
            "praeco_cache_l2_writer_queue_len {}\n\n",
            status.cache.l2.writer_queue.len
        ));

        out.push_str("# HELP praeco_cache_l2_writer_queue_capacity Configured mailbox capacity of the L2 writer actor.\n");
        out.push_str("# TYPE praeco_cache_l2_writer_queue_capacity gauge\n");
        out.push_str(&format!(
            "praeco_cache_l2_writer_queue_capacity {}\n\n",
            status.cache.l2.writer_queue.capacity
        ));

        out.push_str("# HELP praeco_cache_l2_writer_queue_bytes Bytes currently reserved in the bounded L2 write budget.\n");
        out.push_str("# TYPE praeco_cache_l2_writer_queue_bytes gauge\n");
        out.push_str(&format!(
            "praeco_cache_l2_writer_queue_bytes {}\n\n",
            status.cache.l2.writer_queue.bytes_used
        ));

        out.push_str("# HELP praeco_cache_l2_writes_dropped_total Total L2 cache writes dropped due to open circuit, budget exhaustion, or mailbox backpressure.\n");
        out.push_str("# TYPE praeco_cache_l2_writes_dropped_total counter\n");
        out.push_str(&format!(
            "praeco_cache_l2_writes_dropped_total {}\n\n",
            status.cache.l2.writer_queue.writes_dropped
        ));

        out.push_str("# HELP praeco_cache_l2_invalidation_connected Whether the L2 Pub/Sub invalidation listener is currently connected (1=connected, 0=disconnected).\n");
        out.push_str("# TYPE praeco_cache_l2_invalidation_connected gauge\n");
        out.push_str(&format!(
            "praeco_cache_l2_invalidation_connected {}\n",
            if status.cache.l2.invalidation_connected {
                1
            } else {
                0
            }
        ));
    }
    out
}

/// Applies an optional admin control action (`action=mark_dead` / `action=mark_alive`
/// for `upstream=<uri>`, or `action=purge_cache` with optional `namespace=<ns>`).
fn apply_optional_control_action(query: &str, fallback_server: Option<&ServerConfig>) {
    let mut action: Option<&str> = None;
    let mut target_upstream: Option<String> = None;
    let mut target_namespace: Option<String> = None;

    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "action" => action = Some(v),
                "upstream" => target_upstream = Some(urlencoding_decode(v)),
                "namespace" => target_namespace = Some(urlencoding_decode(v)),
                _ => {}
            }
        }
    }

    if action == Some("purge_cache") {
        let cache = crate::middleware::cache::global_response_cache();
        match target_namespace
            .as_deref()
            .map(str::trim)
            .filter(|ns| !ns.is_empty())
        {
            Some(ns) => {
                cache.invalidate_namespace(ns);
                tracing::warn!(
                    target: "admin::audit",
                    action = "purge_cache",
                    namespace = %ns,
                    "Admin response cache namespace purge executed"
                );
            }
            None => {
                cache.invalidate_all();
                tracing::warn!(
                    target: "admin::audit",
                    action = "purge_cache",
                    scope = "all",
                    "Admin response cache full purge executed"
                );
            }
        }
        return;
    }

    let (Some(act), Some(up_str)) = (action, target_upstream) else {
        return;
    };

    let global_cfg = Config::try_global();
    let servers_slice: &[ServerConfig] = if let Some(ref cfg) = global_cfg {
        &cfg.servers
    } else if let Some(srv) = fallback_server {
        std::slice::from_ref(srv)
    } else {
        return;
    };

    for srv in servers_slice {
        for route in &srv.parsed_routes {
            for (_, _, target) in route.iter_targets() {
                for node in &target.upstreams {
                    let node_uri_str = node.uri.to_string();
                    if node_uri_str == up_str
                        || node_uri_str.trim_end_matches('/') == up_str.trim_end_matches('/')
                    {
                        match act {
                            "mark_dead" | "open" => {
                                node.mark_dead();
                                tracing::warn!(
                                    target: "admin::audit",
                                    server = %srv.name,
                                    action = %act,
                                    upstream = %node_uri_str,
                                    "Admin circuit-breaker control action executed"
                                );
                            }
                            "mark_alive" | "close" | "reset" => {
                                node.mark_alive();
                                tracing::warn!(
                                    target: "admin::audit",
                                    server = %srv.name,
                                    action = %act,
                                    upstream = %node_uri_str,
                                    "Admin circuit-breaker control action executed"
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

/// Collects circuit-breaker and telemetry status for a single [`RouteTarget`].
fn collect_route_target_status(
    prefix: String,
    backend_type: &RouteBackendType,
    target: &crate::configuration::RouteTarget,
    now_unix: u64,
    summary: &mut AdminSummary,
) -> AdminRouteStatus {
    let cooldown = target.cooldown_seconds;
    let mut upstreams = Vec::with_capacity(target.upstreams.len());
    let mut route_failover_retries = 0u64;

    for node in &target.upstreams {
        summary.total_upstreams += 1;

        let state = node.circuit_state();
        let is_alive = node.is_alive.load(std::sync::atomic::Ordering::Acquire);
        let is_available = node.is_available(cooldown);
        let active_conn = node
            .active_connections
            .load(std::sync::atomic::Ordering::Relaxed);
        let total_reqs = node
            .total_requests
            .load(std::sync::atomic::Ordering::Relaxed);
        let total_fails = node
            .total_failures
            .load(std::sync::atomic::Ordering::Relaxed);
        let circuit_trips = node
            .circuit_trips
            .load(std::sync::atomic::Ordering::Relaxed);
        let node_failover_retries = node
            .failover_retries
            .load(std::sync::atomic::Ordering::Relaxed);
        let last_response_ms = node
            .last_response_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        let ema_response_ms = node
            .ema_response_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        let consecutive_failures = node
            .consecutive_failures
            .load(std::sync::atomic::Ordering::Relaxed);
        let last_failure_time = node
            .last_failure_time
            .load(std::sync::atomic::Ordering::Acquire);
        let half_open_probe = node
            .half_open_probe_in_flight
            .load(std::sync::atomic::Ordering::Acquire);
        let health_score = node
            .current_score
            .load(std::sync::atomic::Ordering::Relaxed);

        let cooldown_remaining_secs = if !is_alive && last_failure_time > 0 {
            (last_failure_time + cooldown).saturating_sub(now_unix)
        } else {
            0
        };

        let state_str = match state {
            CircuitState::Closed => {
                summary.healthy_upstreams += 1;
                "Closed"
            }
            CircuitState::Open => {
                summary.open_circuits += 1;
                "Open"
            }
            CircuitState::HalfOpen => {
                summary.half_open_circuits += 1;
                "HalfOpen"
            }
        };
        summary.active_connections += active_conn;
        summary.total_upstream_requests += total_reqs;
        summary.total_upstream_failures += total_fails;
        summary.total_circuit_trips += circuit_trips;
        summary.total_failover_retries += node_failover_retries;
        route_failover_retries += node_failover_retries;

        upstreams.push(AdminUpstreamStatus {
            uri: node.uri.to_string(),
            circuit_state: state_str,
            is_alive,
            is_available,
            active_connections: active_conn,
            total_requests: total_reqs,
            total_failures: total_fails,
            circuit_trips,
            failover_retries: node_failover_retries,
            last_response_ms,
            ema_response_ms,
            consecutive_failures,
            last_failure_time,
            cooldown_remaining_secs,
            half_open_probe_in_flight: half_open_probe,
            health_score,
        });
    }

    AdminRouteStatus {
        prefix,
        backend_type: backend_type.as_str().to_string(),
        handler: None,
        strategy: format!("{:?}", target.strategy),
        cooldown_seconds: cooldown,
        max_retries: target.max_retries,
        failure_threshold: target.failure_threshold,
        max_retry_buffer_bytes: target.max_retry_buffer_bytes,
        active_health_check_interval: target.active_health_check_interval,
        failover_retries: route_failover_retries,
        upstreams,
    }
}

fn urlencoding_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let mut chars = input.as_bytes().iter().copied();
    while let Some(b) = chars.next() {
        if b == b'%' {
            let hi = chars.next();
            let lo = chars.next();
            if let (Some(h), Some(l)) = (hi, lo) {
                let hex = [h, l];
                if let Ok(s) = std::str::from_utf8(&hex)
                    && let Ok(val) = u8::from_str_radix(s, 16) {
                        bytes.push(val);
                        continue;
                    }
            }
            bytes.push(b'%');
        } else if b == b'+' {
            bytes.push(b' ');
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminEndpoint {
    Health,
    Status,
    Metrics,
}

/// Resolves an incoming Admin request path (optionally relative to a mounted router `mount_prefix`)
/// into a supported [`AdminEndpoint`], or `None` if the path is unknown.
fn resolve_admin_endpoint(path: &str, mount_prefix: Option<&str>) -> Option<AdminEndpoint> {
    let subpath = match mount_prefix {
        None => path,
        Some(prefix) => {
            let trimmed = prefix.trim_end_matches('/');
            if trimmed.is_empty() {
                if path == "/" {
                    return Some(AdminEndpoint::Status);
                }
                path
            } else {
                let rest = path.strip_prefix(trimmed)?;
                if rest.is_empty() || rest == "/" {
                    return Some(AdminEndpoint::Status);
                }
                rest
            }
        }
    };

    match subpath {
        "/healthz" | "/health" => Some(AdminEndpoint::Health),
        "/metrics" => Some(AdminEndpoint::Metrics),
        "/status" | "/upstreams" => Some(AdminEndpoint::Status),
        _ => None,
    }
}

fn build_admin_response(
    status: StatusCode,
    content_type: &'static str,
    payload: Bytes,
) -> Response<ServiceRespBody> {
    let body = Full::new(payload).map_err(SrvError::from).boxed();
    let mut resp = crate::build_infallible_response(
        status,
        Some(header::HeaderValue::from_static(content_type)),
        body,
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp
}

/// Handles an incoming Admin / Telemetry HTTP request for a standalone `ServiceType::Admin`
/// listener.
pub fn handle_admin_request(
    uri: &Uri,
    method: &Method,
    headers: &HeaderMap,
    fallback_server: Option<&ServerConfig>,
) -> Response<ServiceRespBody> {
    handle_admin_request_with_prefix(uri, method, headers, fallback_server, None)
}

/// Handles an incoming Admin / Telemetry HTTP request (from either `ServiceType::Admin`
/// with `mount_prefix = None`, or `RouteBackendType::Admin` mounted under `mount_prefix`).
pub fn handle_admin_request_with_prefix(
    uri: &Uri,
    method: &Method,
    headers: &HeaderMap,
    fallback_server: Option<&ServerConfig>,
    mount_prefix: Option<&str>,
) -> Response<ServiceRespBody> {
    if *method != Method::GET && *method != Method::POST && *method != Method::HEAD {
        return build_admin_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"Method Not Allowed"),
        );
    }

    let path = uri.path();
    let query = uri.query().unwrap_or("");

    let Some(endpoint) = resolve_admin_endpoint(path, mount_prefix) else {
        return build_admin_response(
            StatusCode::NOT_FOUND,
            "application/json",
            Bytes::from_static(br#"{"error":"Not Found"}"#),
        );
    };

    // Fast liveness check endpoint
    if endpoint == AdminEndpoint::Health {
        let payload = format!(
            r#"{{"status":"ok","uptime_seconds":{}}}"#,
            uptime_seconds()
        );
        return build_admin_response(StatusCode::OK, "application/json", Bytes::from(payload));
    }

    // Optional circuit-breaker control action on POST requests (e.g. ?action=mark_dead&upstream=...)
    if *method == Method::POST && !query.is_empty() {
        let is_unauthenticated_standalone = mount_prefix.is_none()
            && fallback_server.is_some_and(|srv| {
                let has_strict_jwt = srv.layers.enabled.iter().any(|l| {
                    l.eq_ignore_ascii_case("JwtAuth") || l.eq_ignore_ascii_case("JWT")
                }) && srv.authentication != crate::configuration::AuthenticationMethod::OptionalJwt
                    && !srv.layers.jwt_config.as_ref().is_some_and(|c| c.optional);
                let has_rbac = srv
                    .layers
                    .enabled
                    .iter()
                    .any(|l| l.eq_ignore_ascii_case("Rbac"));
                srv.service == crate::configuration::ServiceType::Admin
                    && matches!(
                        srv.authentication,
                        crate::configuration::AuthenticationMethod::None
                            | crate::configuration::AuthenticationMethod::OptionalJwt
                    )
                    && !has_strict_jwt
                    && !has_rbac
            });

        if is_unauthenticated_standalone {
            tracing::warn!(
                target: "admin::audit",
                path = %path,
                "Rejected POST admin control action on unauthenticated Admin listener"
            );
            return build_admin_response(
                StatusCode::FORBIDDEN,
                "application/json",
                Bytes::from_static(br#"{"error":"Admin control actions require authentication"}"#),
            );
        }

        if let Err(reason) = crate::middleware::idp::verify_same_origin(uri, headers) {
            tracing::warn!(
                target: "admin::audit",
                reason = %reason,
                path = %path,
                "Blocked cross-site POST admin control action"
            );
            return build_admin_response(
                StatusCode::FORBIDDEN,
                "application/json",
                Bytes::from_static(br#"{"error":"Cross-site admin control action blocked"}"#),
            );
        }

        apply_optional_control_action(query, fallback_server);
    }

    let status_snapshot = collect_admin_status(fallback_server);

    // Check if Prometheus text format was requested via path, query parameter, or Accept header
    let wants_prometheus = endpoint == AdminEndpoint::Metrics
        || query.contains("format=prometheus")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("application/openmetrics-text") || a.contains("version=0.0.4"));

    if wants_prometheus {
        let text = format_prometheus_metrics(&status_snapshot);
        build_admin_response(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            Bytes::from(text),
        )
    } else {
        let json = serde_json::to_vec(&status_snapshot).unwrap_or_else(|_| b"{}".to_vec());
        build_admin_response(StatusCode::OK, "application/json", Bytes::from(json))
    }
}

/// Standalone Tower [`Service`] for `ServiceType::Admin`.
#[derive(Clone)]
pub struct AdminService {
    server_config: Option<Arc<ServerConfig>>,
}

impl AdminService {
    pub fn new(server_config: Option<Arc<ServerConfig>>) -> Self {
        Self { server_config }
    }
}

impl Service<Request<SrvBody>> for AdminService {
    type Response = Response<ServiceRespBody>;
    type Error = SrvError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<SrvBody>) -> Self::Future {
        let (parts, _body) = req.into_parts();
        let fallback = self.server_config.clone();
        Box::pin(async move {
            Ok(handle_admin_request(
                &parts.uri,
                &parts.method,
                &parts.headers,
                fallback.as_deref(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configuration::{LbStrategy, ParsedRoute, Protocol, RouteTarget, ServiceType, UpstreamNode};
    use http_body_util::BodyExt;
    use std::sync::atomic::AtomicUsize;

    fn build_mock_server_config() -> ServerConfig {
        let node_alive = UpstreamNode::new("https://127.0.0.1:50051".parse().unwrap());
        node_alive
            .total_requests
            .store(42, std::sync::atomic::Ordering::Relaxed);
        node_alive.record_latency_ms(12);

        let node_dead = UpstreamNode::new("https://127.0.0.1:59999".parse().unwrap());
        node_dead.mark_dead();
        node_dead
            .failover_retries
            .store(3, std::sync::atomic::Ordering::Relaxed);

        let target = Arc::new(RouteTarget {
            upstreams: vec![node_dead, node_alive],
            strategy: LbStrategy::RoundRobin,
            rr_counter: AtomicUsize::new(0),
            cooldown_seconds: 10,
            max_retries: 2,
            failure_threshold: 3,
            max_retry_buffer_bytes: 65536,
            active_health_check_interval: 60,
            #[cfg(feature = "grpc")]
            grpc_pool: tokio::sync::RwLock::new(None),
            #[cfg(feature = "grpc")]
            grpc_reflection_lock: tokio::sync::Mutex::new(()),
        });

        let route = ParsedRoute {
            prefix: "/".to_string(),
            target,
            backend_type: RouteBackendType::GrpcPassthrough,
            aggregate_targets: Vec::new(),
            aggregate_payload_mode: crate::configuration::AggregatePayloadMode::default(),
            expose_upstream_errors: false,
            aggregate_deadline_ms: None,
            max_request_bytes: crate::configuration::DEFAULT_MAX_BUFFERED_REQUEST_BYTES,
            max_response_bytes: crate::configuration::DEFAULT_MAX_AGGREGATE_RESPONSE_BYTES,
            header_policy: crate::configuration::RouteHeaderPolicy::default(),
            retry_put_delete: true,
            local_backend: None,
        };

        let toml_str = r#"
            name = "test_gateway"
            ip = "127.0.0.1"
            port = 8080
            protocol = "https"
            service = "Router"
            [Layers]
            enabled = ["TraceId", "Logger"]
        "#;
        let mut srv: ServerConfig = toml::from_str(toml_str).unwrap();
        srv.protocol = Protocol::Https;
        srv.service = ServiceType::Router;
        srv.parsed_routes = vec![route];
        srv.pki_info.server_cert_valid_until_unix = Some(
            (SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 30 * 86_400) as i64,
        );
        crate::configuration::ServerMetrics::inc_total_requests("test_gateway");
        crate::configuration::ServerMetrics::inc_blocked_ip_filter("test_gateway");
        srv
    }

    #[tokio::test]
    async fn test_admin_json_status_reports_circuit_breaker_states() {
        let srv = build_mock_server_config();
        let uri: Uri = "https://admin.example.test/api/GetPraecoStatus"
            .parse()
            .unwrap();
        let headers = HeaderMap::new();

        let resp = handle_admin_request_with_prefix(
            &uri,
            &Method::POST,
            &headers,
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );

        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();

        assert_eq!(json["status"], "ok");
        assert_eq!(json["summary"]["total_upstreams"], 2);
        assert_eq!(json["summary"]["healthy_upstreams"], 1);
        assert_eq!(json["summary"]["open_circuits"], 1);
        assert_eq!(json["summary"]["total_upstream_requests"], 42);
        assert_eq!(json["summary"]["total_upstream_failures"], 1);
        assert_eq!(json["summary"]["total_circuit_trips"], 1);
        assert_eq!(json["summary"]["total_failover_retries"], 3);

        let srv_json = &json["servers"][0];
        assert!(srv_json["traffic_and_security"]["total_requests"].as_u64().unwrap() >= 1);
        assert!(srv_json["traffic_and_security"]["blocked_ip_filter"].as_u64().unwrap() >= 1);
        assert!(srv_json["pki"]["server_cert_days_remaining"].as_i64().unwrap() >= 29);

        let route_json = &srv_json["routes"][0];
        assert_eq!(route_json["failover_retries"], 3);

        let upstreams = route_json["upstreams"].as_array().unwrap();
        assert_eq!(upstreams[0]["uri"], "https://127.0.0.1:59999/");
        assert_eq!(upstreams[0]["circuit_state"], "Open");
        assert_eq!(upstreams[0]["is_alive"], false);
        assert_eq!(upstreams[0]["total_failures"], 1);
        assert_eq!(upstreams[0]["circuit_trips"], 1);
        assert_eq!(upstreams[0]["failover_retries"], 3);

        assert_eq!(upstreams[1]["uri"], "https://127.0.0.1:50051/");
        assert_eq!(upstreams[1]["circuit_state"], "Closed");
        assert_eq!(upstreams[1]["is_alive"], true);
        assert_eq!(upstreams[1]["total_requests"], 42);
        assert_eq!(upstreams[1]["last_response_ms"], 12);
        assert_eq!(upstreams[1]["ema_response_ms"], 12);
    }

    #[tokio::test]
    async fn test_admin_prometheus_metrics_output() {
        let srv = build_mock_server_config();
        let uri: Uri = "http://127.0.0.1:9090/metrics".parse().unwrap();
        let headers = HeaderMap::new();

        let resp = handle_admin_request(&uri, &Method::GET, &headers, Some(&srv));
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(body_bytes.to_vec()).unwrap();

        assert!(text.contains(
            r#"praeco_upstream_circuit_state{server="test_gateway",route="/",upstream="https://127.0.0.1:59999/"} 1"#
        ));
        assert!(text.contains(
            r#"praeco_upstream_circuit_state{server="test_gateway",route="/",upstream="https://127.0.0.1:50051/"} 0"#
        ));
    }

    #[tokio::test]
    async fn test_admin_unknown_paths_return_not_found() {
        let srv = build_mock_server_config();
        let headers = HeaderMap::new();

        for invalid_uri in [
            "http://127.0.0.1:9090/xstatusx",
            "http://127.0.0.1:9090/",
            "http://127.0.0.1:9090/status/extra",
            "http://127.0.0.1:9090/foo/metrics",
            "http://127.0.0.1:9090/foo/healthz",
        ] {
            let uri: Uri = invalid_uri.parse().unwrap();
            let resp = handle_admin_request(&uri, &Method::GET, &headers, Some(&srv));
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "expected 404 for {invalid_uri}"
            );
            let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
            assert_eq!(json["error"], "Not Found");
        }

        // Valid standalone endpoints must still return 200 OK
        for valid_uri in [
            "http://127.0.0.1:9090/status",
            "http://127.0.0.1:9090/upstreams",
            "http://127.0.0.1:9090/healthz",
            "http://127.0.0.1:9090/health",
            "http://127.0.0.1:9090/metrics",
        ] {
            let uri: Uri = valid_uri.parse().unwrap();
            let resp = handle_admin_request(&uri, &Method::GET, &headers, Some(&srv));
            assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {valid_uri}");
        }

        // Mounted RouteBackendType::Admin sub-paths
        let bad_mounted: Uri = "https://example.com/api/GetPraecoStatus/xstatusx"
            .parse()
            .unwrap();
        let resp = handle_admin_request_with_prefix(
            &bad_mounted,
            &Method::GET,
            &headers,
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let good_mounted_metrics: Uri = "https://example.com/api/GetPraecoStatus/metrics"
            .parse()
            .unwrap();
        let resp = handle_admin_request_with_prefix(
            &good_mounted_metrics,
            &Method::GET,
            &headers,
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_admin_reports_extended_server_metrics() {
        let srv = build_mock_server_config();
        let m = crate::configuration::ServerMetrics::for_server("test_gateway");
        m.active_connections
            .store(7, std::sync::atomic::Ordering::Relaxed);
        m.connections_rejected_global
            .fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        m.connections_rejected_ip
            .fetch_add(3, std::sync::atomic::Ordering::Relaxed);
        crate::configuration::ServerMetrics::inc_blocked_path_sanitizer("test_gateway");
        crate::configuration::ServerMetrics::inc_blocked_jwt_auth("test_gateway");
        crate::configuration::ServerMetrics::inc_concurrency_limited("test_gateway");
        crate::configuration::ServerMetrics::inc_payload_too_large("test_gateway");
        crate::configuration::ServerMetrics::inc_decompression_limit_exceeded("test_gateway");
        crate::configuration::ServerMetrics::record_response("test_gateway", 200, 15);
        crate::configuration::ServerMetrics::record_response("test_gateway", 502, 35);

        let headers = HeaderMap::new();
        let status_uri: Uri = "http://127.0.0.1:9090/status".parse().unwrap();
        let status_resp = handle_admin_request(&status_uri, &Method::GET, &headers, Some(&srv));
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status_bytes = status_resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();

        let ts = &json["servers"][0]["traffic_and_security"];
        assert_eq!(ts["active_connections"], 7);
        assert!(ts["connections_rejected_global"].as_u64().unwrap() >= 2);
        assert!(ts["connections_rejected_ip"].as_u64().unwrap() >= 3);
        assert!(ts["blocked_path_sanitizer"].as_u64().unwrap() >= 1);
        assert!(ts["blocked_jwt_auth"].as_u64().unwrap() >= 1);
        assert!(ts["concurrency_limited"].as_u64().unwrap() >= 1);
        assert!(ts["payload_too_large"].as_u64().unwrap() >= 1);
        assert!(ts["decompression_limit_exceeded"].as_u64().unwrap() >= 1);
        assert!(ts["responses_2xx"].as_u64().unwrap() >= 1);
        assert!(ts["responses_5xx"].as_u64().unwrap() >= 1);
        assert!(ts["last_response_ms"].is_number());
        assert!(ts["ema_response_ms"].is_number());

        let metrics_uri: Uri = "http://127.0.0.1:9090/metrics".parse().unwrap();
        let metrics_resp = handle_admin_request(&metrics_uri, &Method::GET, &headers, Some(&srv));
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let metrics_bytes = metrics_resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(metrics_bytes.to_vec()).unwrap();

        for expected in [
            r#"praeco_server_active_connections{server="test_gateway"} 7"#,
            r#"praeco_server_connections_rejected_total{server="test_gateway",reason="global_limit"}"#,
            r#"praeco_server_connections_rejected_total{server="test_gateway",reason="ip_limit"}"#,
            r#"praeco_server_blocked_requests_total{server="test_gateway",reason="path_sanitizer"}"#,
            r#"praeco_server_blocked_requests_total{server="test_gateway",reason="jwt_auth"}"#,
            r#"praeco_server_blocked_requests_total{server="test_gateway",reason="concurrency_limit"}"#,
            r#"praeco_server_blocked_requests_total{server="test_gateway",reason="payload_too_large"}"#,
            r#"praeco_server_blocked_requests_total{server="test_gateway",reason="decompression_limit"}"#,
            r#"praeco_server_responses_total{server="test_gateway",status_class="2xx"}"#,
            r#"praeco_server_responses_total{server="test_gateway",status_class="5xx"}"#,
            r#"praeco_server_last_response_ms{server="test_gateway"}"#,
            r#"praeco_server_ema_response_ms{server="test_gateway"}"#,
        ] {
            assert!(text.contains(expected), "missing metric line: {expected}");
        }
    }

    #[tokio::test]
    async fn test_admin_reports_tls_pqc_handshake_metrics() {
        let mut srv = build_mock_server_config();
        let server_name = "tls_pqc_metrics_gateway";
        srv.name = server_name.to_string();

        // 2 full PQC + 1 resumed PQC = 3 PQC; 1 full classical + 1 resumed classical = 2 classical; 2 resumed total.
        crate::configuration::ServerMetrics::record_tls_handshake(server_name, true, false);
        crate::configuration::ServerMetrics::record_tls_handshake(server_name, true, false);
        crate::configuration::ServerMetrics::record_tls_handshake(server_name, true, true);
        crate::configuration::ServerMetrics::record_tls_handshake(server_name, false, false);
        crate::configuration::ServerMetrics::record_tls_handshake(server_name, false, true);

        let headers = HeaderMap::new();
        let status_uri: Uri = "http://127.0.0.1:9090/status".parse().unwrap();
        let status_resp = handle_admin_request(&status_uri, &Method::GET, &headers, Some(&srv));
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status_bytes = status_resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();

        assert_eq!(json["summary"]["total_tls_handshakes_pqc"], 3);
        assert_eq!(json["summary"]["total_tls_handshakes_classical"], 2);
        assert_eq!(json["summary"]["total_tls_handshakes_resumed"], 2);

        let ts = &json["servers"][0]["traffic_and_security"];
        assert_eq!(ts["tls_handshakes_pqc"], 3);
        assert_eq!(ts["tls_handshakes_classical"], 2);
        assert_eq!(ts["tls_handshakes_resumed"], 2);

        let metrics_uri: Uri = "http://127.0.0.1:9090/metrics".parse().unwrap();
        let metrics_resp = handle_admin_request(&metrics_uri, &Method::GET, &headers, Some(&srv));
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let metrics_bytes = metrics_resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(metrics_bytes.to_vec()).unwrap();

        for expected in [
            r#"praeco_server_tls_handshakes_total{server="tls_pqc_metrics_gateway",kx_type="pqc"} 3"#,
            r#"praeco_server_tls_handshakes_total{server="tls_pqc_metrics_gateway",kx_type="classical"} 2"#,
            r#"praeco_server_tls_handshakes_resumed_total{server="tls_pqc_metrics_gateway"} 2"#,
        ] {
            assert!(text.contains(expected), "missing metric line: {expected}");
        }
    }

    #[cfg(feature = "grpc")]
    #[tokio::test]
    async fn test_admin_upstreams_reports_and_controls_aggregate_targets() {
        let toml_str = r#"
            name = "agg_admin_test"
            enabled = true
            protocol = "http"
            service = "Router"
            ip = "127.0.0.1"
            port = 8080

            [RouterParams]
            protocol = "http"

            [Layers]
            enabled = []

            [ReverseRoutes."/api/dashboard"]
            backend_type = "aggregate"

            [[ReverseRoutes."/api/dashboard".targets]]
            key = "user"
            backend_type = "grpc_transcoding"
            upstreams = ["http://127.0.0.1:50051"]
            path = "/user.UserService/GetUser"

            [[ReverseRoutes."/api/dashboard".targets]]
            key = "notifications"
            backend_type = "rest"
            upstreams = ["http://127.0.0.1:8081"]
            path = "/v1/notifications"
        "#;
        let mut srv: ServerConfig = toml::from_str(toml_str).unwrap();
        srv.finalize().unwrap();

        let status = collect_admin_status(Some(&srv));
        assert_eq!(status.summary.total_routes, 1);
        assert_eq!(status.summary.total_upstreams, 2);
        let routes = &status.servers[0].routes;
        assert_eq!(routes[0].prefix, "/api/dashboard [target:user]");
        assert_eq!(routes[1].prefix, "/api/dashboard [target:notifications]");

        // Mark gRPC sub-target dead via admin control endpoint
        let headers = HeaderMap::new();
        let mark_dead_uri: Uri =
            "http://127.0.0.1:9090/upstreams?action=mark_dead&upstream=http://127.0.0.1:50051/"
                .parse()
                .unwrap();
        let resp = handle_admin_request(&mark_dead_uri, &Method::POST, &headers, Some(&srv));
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            !srv.parsed_routes[0].aggregate_targets[0].target.upstreams[0]
                .is_alive
                .load(std::sync::atomic::Ordering::Acquire)
        );
    }

    #[tokio::test]
    async fn test_unauthenticated_standalone_admin_is_read_only_and_csrf_protected() {
        let toml_str = r#"
            name = "readonly_admin_test"
            enabled = true
            protocol = "http"
            service = "Admin"
            authentication = "None"
            ip = "127.0.0.1"
            port = 9090

            [Layers]
            enabled = []
        "#;
        let mut srv: ServerConfig = toml::from_str(toml_str).unwrap();
        srv.finalize().unwrap();

        let headers = HeaderMap::new();
        let status_uri: Uri = "http://127.0.0.1:9090/status".parse().unwrap();
        let get_resp = handle_admin_request(&status_uri, &Method::GET, &headers, Some(&srv));
        assert_eq!(get_resp.status(), StatusCode::OK);

        // POST control action on unauthenticated standalone AdminService must be forbidden
        let mark_dead_uri: Uri =
            "http://127.0.0.1:9090/status?action=mark_dead&upstream=http://127.0.0.1:50051/"
                .parse()
                .unwrap();
        let post_resp = handle_admin_request(&mark_dead_uri, &Method::POST, &headers, Some(&srv));
        assert_eq!(post_resp.status(), StatusCode::FORBIDDEN);

        // Cross-site Sec-Fetch-Site on mounted/authenticated admin POST must also be blocked
        let mut router_srv = ServerConfig {
            name: "mounted_admin".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8080),
            service: crate::configuration::ServiceType::Router,
            ..Default::default()
        };
        router_srv.finalize().unwrap();

        let mut csrf_headers = HeaderMap::new();
        csrf_headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        let csrf_resp = handle_admin_request_with_prefix(
            &"http://127.0.0.1:8080/api/GetPraecoStatus?action=mark_dead&upstream=http://127.0.0.1:50051/"
                .parse()
                .unwrap(),
            &Method::POST,
            &csrf_headers,
            Some(&router_srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(csrf_resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_prometheus_metrics_escapes_labels_and_blocks_cross_origin_post() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            escape_prometheus_label("srv\"1\\test\ninject"),
            "srv\\\"1\\\\test\\ninject"
        );

        let mut router_srv = ServerConfig {
            name: "mounted_admin_origin".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8080),
            service: crate::configuration::ServiceType::Router,
            ..Default::default()
        };
        router_srv.finalize()?;

        let mut origin_headers = HeaderMap::new();
        origin_headers.insert(header::HOST, header::HeaderValue::from_static("127.0.0.1:8080"));
        origin_headers.insert(header::ORIGIN, header::HeaderValue::from_static("https://evil.example"));
        let uri: Uri = "http://127.0.0.1:8080/api/GetPraecoStatus?action=mark_dead&upstream=http://127.0.0.1:50051/".parse()?;
        let resp = handle_admin_request_with_prefix(
            &uri,
            &Method::POST,
            &origin_headers,
            Some(&router_srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        Ok(())
    }

    #[test]
    fn test_admin_post_same_origin_http2_authority_without_host_header() -> Result<(), Box<dyn std::error::Error>> {
        let mut router_srv = ServerConfig {
            name: "mounted_admin_h2".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8443),
            service: crate::configuration::ServiceType::Router,
            ..Default::default()
        };
        router_srv.finalize()?;

        let uri: Uri = "https://127.0.0.1:8443/api/GetPraecoStatus?action=mark_dead&upstream=http://127.0.0.1:50051/".parse()?;
        let mut h2_same_origin = HeaderMap::new();
        h2_same_origin.insert(header::ORIGIN, header::HeaderValue::from_static("https://127.0.0.1:8443"));
        h2_same_origin.insert("sec-fetch-site", header::HeaderValue::from_static("same-origin"));

        let resp_ok = handle_admin_request_with_prefix(
            &uri,
            &Method::POST,
            &h2_same_origin,
            Some(&router_srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(resp_ok.status(), StatusCode::OK);

        let mut h2_cross_origin = HeaderMap::new();
        h2_cross_origin.insert(header::ORIGIN, header::HeaderValue::from_static("https://evil.example:8443"));
        let resp_forbidden = handle_admin_request_with_prefix(
            &uri,
            &Method::POST,
            &h2_cross_origin,
            Some(&router_srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(resp_forbidden.status(), StatusCode::FORBIDDEN);
        Ok(())
    }

    #[test]
    fn test_admin_prometheus_cache_metrics_and_purge_cache() -> Result<(), Box<dyn std::error::Error>> {
        let _serial = crate::middleware::cache::GLOBAL_CACHE_TEST_LOCK.blocking_lock();
        let mut router_srv = ServerConfig {
            name: "cache_admin_test".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8443),
            service: crate::configuration::ServiceType::Router,
            ..Default::default()
        };
        router_srv.finalize()?;

        crate::configuration::ServerMetrics::inc_cache_hit("cache_admin_test");
        crate::configuration::ServerMetrics::inc_cache_miss("cache_admin_test");

        let metrics_uri: Uri = "https://127.0.0.1:8443/api/GetPraecoStatus/metrics".parse()?;
        let metrics_resp = handle_admin_request_with_prefix(
            &metrics_uri,
            &Method::GET,
            &HeaderMap::new(),
            Some(&router_srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        assert_eq!(
            metrics_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let rt = tokio::runtime::Runtime::new()?;
        let body = rt.block_on(async {
            metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        });
        let text = String::from_utf8(body.to_vec())?;
        assert!(text.contains("praeco_cache_entries "));
        assert!(text.contains("praeco_cache_bytes_used "));
        assert!(text.contains(
            "praeco_server_cache_requests_total{server=\"cache_admin_test\",outcome=\"hit\"}"
        ));
        assert!(text.contains(
            "praeco_server_cache_invalidations_total{server=\"cache_admin_test\"}"
        ));

        // Same-origin POST purge_cache succeeds
        let purge_uri: Uri =
            "https://127.0.0.1:8443/api/GetPraecoStatus?action=purge_cache&namespace=shared_ns"
                .parse()?;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            header::HeaderValue::from_static("https://127.0.0.1:8443"),
        );
        headers.insert(
            "sec-fetch-site",
            header::HeaderValue::from_static("same-origin"),
        );
        let purge_resp = handle_admin_request_with_prefix(
            &purge_uri,
            &Method::POST,
            &headers,
            Some(&router_srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(purge_resp.status(), StatusCode::OK);
        Ok(())
    }

    #[test]
    fn test_admin_status_includes_global_and_per_server_cache_metrics() -> Result<(), Box<dyn std::error::Error>> {
        let _serial = crate::middleware::cache::GLOBAL_CACHE_TEST_LOCK.blocking_lock();
        let rt = tokio::runtime::Runtime::new()?;

        let enabled_toml = r#"
            name = "cache_status_enabled_srv"
            enabled = true
            protocol = "http"
            service = "Router"
            ip = "127.0.0.1"
            port = 8080

            [RouterParams]
            protocol = "http"

            [Layers]
            enabled = ["Cache"]

            [Layers.Cache]
            namespace = "shared_ui"

            [Layers.Cache.rules."/admin*"]
            ttl_seconds = 300
            scope = "per_role"

            [Layers.Cache.rules."/favicon.ico"]
            ttl_seconds = 3600
            scope = "public"

            [Layers.Cache.invalidations]
            "POST /api/UpdateUi" = ["shared_ui"]
        "#;
        let mut enabled_srv: ServerConfig = toml::from_str(enabled_toml)?;
        enabled_srv.finalize()?;

        crate::configuration::ServerMetrics::inc_cache_hit("cache_status_enabled_srv");
        crate::configuration::ServerMetrics::inc_cache_hit("cache_status_enabled_srv");
        crate::configuration::ServerMetrics::inc_cache_miss("cache_status_enabled_srv");
        crate::configuration::ServerMetrics::inc_cache_coalesced("cache_status_enabled_srv");
        crate::configuration::ServerMetrics::inc_cache_bypass("cache_status_enabled_srv");
        crate::configuration::ServerMetrics::inc_cache_invalidation("cache_status_enabled_srv");

        let status_uri: Uri = "http://127.0.0.1:9090/status".parse()?;
        let resp = handle_admin_request(&status_uri, &Method::GET, &HeaderMap::new(), Some(&enabled_srv));
        assert_eq!(resp.status(), StatusCode::OK);
        let body = rt.block_on(async { resp.into_body().collect().await.unwrap().to_bytes() });
        let json: serde_json::Value = serde_json::from_slice(&body)?;

        let shared_cache_cfg = crate::middleware::cache::global_response_cache()
            .config()
            .clone();
        assert_eq!(json["cache"]["enabled"], shared_cache_cfg.enabled);
        assert_eq!(json["cache"]["max_bytes"], shared_cache_cfg.max_bytes);
        assert_eq!(
            json["cache"]["default_ttl_seconds"],
            shared_cache_cfg.default_ttl_seconds
        );
        assert_eq!(
            json["cache"]["max_entry_bytes"],
            shared_cache_cfg.max_entry_bytes
        );
        assert_eq!(
            json["cache"]["max_request_body_bytes"],
            shared_cache_cfg.max_request_body_bytes
        );
        assert_eq!(
            json["cache"]["respect_cache_control"],
            shared_cache_cfg.respect_cache_control
        );
        assert_eq!(
            json["cache"]["expose_cache_header"],
            shared_cache_cfg.expose_cache_header
        );
        assert!(json["cache"]["entries"].is_u64());
        assert!(json["cache"]["bytes_used"].is_u64());
        assert!(json["cache"]["total_hits"].as_u64().unwrap_or(0) >= 2);
        assert!(json["cache"]["total_misses"].as_u64().unwrap_or(0) >= 1);
        assert!(json["cache"]["total_coalesced"].as_u64().unwrap_or(0) >= 1);
        assert!(json["cache"]["total_bypasses"].as_u64().unwrap_or(0) >= 1);
        assert!(json["cache"]["total_invalidations"].as_u64().unwrap_or(0) >= 1);

        let srv_cache = &json["servers"][0]["cache"];
        assert_eq!(srv_cache["enabled"], shared_cache_cfg.enabled);
        assert_eq!(srv_cache["namespace"], "shared_ui");
        assert_eq!(srv_cache["rules_count"], 2);
        assert_eq!(srv_cache["invalidations_rules_count"], 1);
        assert_eq!(srv_cache["hits"], 2);
        assert_eq!(srv_cache["misses"], 1);
        assert_eq!(srv_cache["coalesced"], 1);
        assert_eq!(srv_cache["bypasses"], 1);
        assert_eq!(srv_cache["invalidations"], 1);

        // Server without Cache layer reports disabled state, null namespace, and zero rules
        let mut disabled_srv = ServerConfig {
            name: "cache_status_disabled_srv".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8081),
            service: crate::configuration::ServiceType::Router,
            ..Default::default()
        };
        disabled_srv.finalize()?;

        let disabled_resp =
            handle_admin_request(&status_uri, &Method::GET, &HeaderMap::new(), Some(&disabled_srv));
        assert_eq!(disabled_resp.status(), StatusCode::OK);
        let disabled_body =
            rt.block_on(async { disabled_resp.into_body().collect().await.unwrap().to_bytes() });
        let disabled_json: serde_json::Value = serde_json::from_slice(&disabled_body)?;
        let disabled_cache = &disabled_json["servers"][0]["cache"];
        assert_eq!(disabled_cache["enabled"], false);
        assert!(disabled_cache["namespace"].is_null());
        assert_eq!(disabled_cache["rules_count"], 0);
        assert_eq!(disabled_cache["invalidations_rules_count"], 0);
        assert_eq!(disabled_cache["hits"], 0);
        assert_eq!(disabled_cache["misses"], 0);
        assert_eq!(disabled_cache["coalesced"], 0);
        assert_eq!(disabled_cache["bypasses"], 0);
        assert_eq!(disabled_cache["invalidations"], 0);

        Ok(())
    }

    #[cfg(not(feature = "cache-l2-dragonfly"))]
    #[test]
    fn test_admin_default_build_omits_l2_fields_and_metrics()
    -> Result<(), Box<dyn std::error::Error>> {
        let _serial = crate::middleware::cache::GLOBAL_CACHE_TEST_LOCK.blocking_lock();
        let rt = tokio::runtime::Runtime::new()?;

        let mut srv = ServerConfig {
            name: "default_no_l2_srv".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8080),
            service: crate::configuration::ServiceType::Router,
            ..Default::default()
        };
        srv.finalize()?;

        let status_uri: Uri = "http://127.0.0.1:9090/status".parse()?;
        let status_resp = handle_admin_request(&status_uri, &Method::GET, &HeaderMap::new(), Some(&srv));
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status_body = rt.block_on(async { status_resp.into_body().collect().await.unwrap().to_bytes() });
        let json: serde_json::Value = serde_json::from_slice(&status_body)?;
        assert!(json["cache"].get("l2").is_none());
        assert!(json["cache"].get("total_hits_l2").is_none());
        assert!(json["servers"][0]["cache"].get("hits_l2").is_none());

        let metrics_uri: Uri = "http://127.0.0.1:9090/metrics".parse()?;
        let metrics_resp = handle_admin_request(&metrics_uri, &Method::GET, &HeaderMap::new(), Some(&srv));
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let metrics_body =
            rt.block_on(async { metrics_resp.into_body().collect().await.unwrap().to_bytes() });
        let metrics_text = String::from_utf8(metrics_body.to_vec())?;
        assert!(!metrics_text.contains("praeco_cache_l2_"));
        assert!(!metrics_text.contains("outcome=\"hit_l2\""));
        Ok(())
    }

    #[cfg(feature = "cache-l2-dragonfly")]
    #[tokio::test]
    async fn test_admin_l2_status_prometheus_metrics_secret_redaction_and_cluster_purge()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::configuration::{CacheScope, GlobalCacheConfig, L2CacheConfig, ServerMetrics};
        use crate::middleware::cache::{
            CacheKey, CachedResponse, SharedResponseCache, configure_global_response_cache,
            global_response_cache, reconcile_global_l2_cache, reconcile_global_l2_cache_with,
            shutdown_global_l2_cache,
        };
        use crate::middleware::cache::l2::{InMemoryL2Cluster, L2CacheBackend};
        use smallvec::SmallVec;
        use std::sync::Arc;
        use std::time::Duration;

        let _serial = crate::middleware::cache::GLOBAL_CACHE_TEST_LOCK.lock().await;
        shutdown_global_l2_cache().await;
        configure_global_response_cache(None);

        let pw_path = std::env::temp_dir()
            .join(format!("praeco_admin_l2_secret_{}.txt", uuid::Uuid::new_v4()));
        tokio::fs::write(&pw_path, "SUPER_SECRET_L2_PW_DO_NOT_LEAK\n").await?;

        let mut srv = ServerConfig {
            name: "l2_admin_srv".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8443),
            service: crate::configuration::ServiceType::Router,
            ..Default::default()
        };
        srv.finalize()?;

        // Part A: Live otp-actor DragonflyL2Backend telemetry + K-10 secret redaction
        let l2_cfg = L2CacheConfig {
            enabled: true,
            url: "rediss://svc_user@dragonfly.internal:6379/0?auth_token=QUERY_SECRET_TOKEN_999"
                .to_string(),
            password_file: Some(pw_path.to_string_lossy().into_owned()),
            key_prefix: "praeco_admin".to_string(),
            write_queue_capacity: 128,
            max_write_queue_bytes: 4 * 1024 * 1024,
            ..Default::default()
        };
        let global_cfg = GlobalCacheConfig {
            enabled: true,
            max_bytes: 2 * 1024 * 1024,
            default_ttl_seconds: 60,
            max_entry_bytes: 64 * 1024,
            l2: Some(l2_cfg),
            ..Default::default()
        };

        reconcile_global_l2_cache(Some(&global_cfg)).await;
        let _ = tokio::fs::remove_file(&pw_path).await;

        ServerMetrics::inc_cache_l2_hit("l2_admin_srv");
        ServerMetrics::inc_cache_l2_miss("l2_admin_srv");
        ServerMetrics::inc_cache_l2_error("l2_admin_srv");
        ServerMetrics::inc_cache_l2_write_dropped("l2_admin_srv");

        let status_uri: Uri = "https://127.0.0.1:8443/api/GetPraecoStatus".parse()?;
        let status_resp = handle_admin_request_with_prefix(
            &status_uri,
            &Method::GET,
            &HeaderMap::new(),
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status_raw = status_resp.into_body().collect().await.unwrap().to_bytes();
        let status_text = String::from_utf8(status_raw.to_vec())?;
        let status_json: serde_json::Value = serde_json::from_str(&status_text)?;

        assert_eq!(status_json["cache"]["l2"]["enabled"], true);
        assert_eq!(
            status_json["cache"]["l2"]["endpoint_redacted"],
            "rediss://dragonfly.internal:6379/0"
        );
        assert_eq!(status_json["cache"]["l2"]["circuit_state"], "Closed");
        assert_eq!(status_json["cache"]["l2"]["writer_queue"]["capacity"], 128);
        assert_eq!(
            status_json["cache"]["l2"]["writer_queue"]["max_bytes"],
            4 * 1024 * 1024
        );
        assert!(matches!(
            status_json["cache"]["l2"]["actor_health"].as_str(),
            Some("ok" | "degraded")
        ));
        assert!(status_json["cache"]["total_hits_l2"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(status_json["servers"][0]["cache"]["hits_l2"], 1);
        assert_eq!(status_json["servers"][0]["cache"]["misses_l2"], 1);
        assert_eq!(status_json["servers"][0]["cache"]["errors_l2"], 1);
        assert_eq!(status_json["servers"][0]["cache"]["writes_dropped_l2"], 1);

        let metrics_uri: Uri = "https://127.0.0.1:8443/api/GetPraecoStatus/metrics".parse()?;
        let metrics_resp = handle_admin_request_with_prefix(
            &metrics_uri,
            &Method::GET,
            &HeaderMap::new(),
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let metrics_raw = metrics_resp.into_body().collect().await.unwrap().to_bytes();
        let metrics_text = String::from_utf8(metrics_raw.to_vec())?;

        assert!(metrics_text.contains(
            "praeco_server_cache_requests_total{server=\"l2_admin_srv\",outcome=\"hit_l2\"} 1"
        ));
        assert!(metrics_text.contains("praeco_cache_l2_state 1\n"));
        assert!(metrics_text.contains("praeco_cache_l2_writer_queue_len "));
        assert!(metrics_text.contains("praeco_cache_l2_writer_queue_capacity 128\n"));
        assert!(metrics_text.contains("praeco_cache_l2_writer_queue_bytes "));
        assert!(metrics_text.contains("praeco_cache_l2_writes_dropped_total "));
        assert!(metrics_text.contains("praeco_cache_l2_invalidation_connected "));

        // Negative secret assertions (K-10)
        for leaked in [
            "SUPER_SECRET_L2_PW_DO_NOT_LEAK",
            "QUERY_SECRET_TOKEN_999",
            "svc_user",
            "praeco_admin_l2_secret",
        ] {
            assert!(
                !status_text.contains(leaked),
                "secret or credential '{leaked}' must never appear in /status JSON"
            );
            assert!(
                !metrics_text.contains(leaked),
                "secret or credential '{leaked}' must never appear in /metrics"
            );
        }

        // Part B: Cluster-wide purge_cache propagation & circuit Open/Disabled reporting
        let cluster = InMemoryL2Cluster::new();
        let node_a_holder = std::sync::Arc::new(std::sync::OnceLock::new());
        let cluster_for_a = Arc::clone(&cluster);
        let holder_for_a = Arc::clone(&node_a_holder);

        let cluster_cfg = GlobalCacheConfig {
            enabled: true,
            max_bytes: 2 * 1024 * 1024,
            default_ttl_seconds: 60,
            max_entry_bytes: 64 * 1024,
            l2: Some(L2CacheConfig {
                enabled: true,
                url: "redis://cluster.internal:6379/0".to_string(),
                key_prefix: "praeco_cluster".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };

        reconcile_global_l2_cache_with(Some(&cluster_cfg), move |_cfg, on_inv| {
            let backend = cluster_for_a.connect_node(
                "praeco_cluster",
                Duration::from_secs(30),
                Duration::from_millis(200),
                1024,
                4 * 1024 * 1024,
                on_inv,
            );
            let _ = holder_for_a.set(Arc::clone(&backend));
            async move { Ok(backend as Arc<dyn L2CacheBackend>) }
        })
        .await
        .expect("attach InMemoryL2Backend node A");

        let node_a_cache = global_response_cache();
        let peer_cache = SharedResponseCache::new_with_l2_factory(cluster_cfg, |on_inv| {
            cluster.connect_node(
                "praeco_cluster",
                Duration::from_secs(30),
                Duration::from_millis(200),
                1024,
                4 * 1024 * 1024,
                on_inv,
            )
        });

        let make_key = |cache: &SharedResponseCache, ns: &str, path: &str| CacheKey {
            namespace: Arc::from(ns),
            generation: cache.current_generation(ns),
            scope: CacheScope::Public,
            method: "GET",
            path_and_query: Arc::from(path),
            vary_values: SmallVec::new(),
            scope_key: Arc::from(""),
            body_hash: None,
            post_encoding: None,
        };
        let sample_entry = || {
            Arc::new(CachedResponse::from_l2_parts(
                StatusCode::OK,
                HeaderMap::new(),
                Bytes::from_static(b"cached-payload"),
                None,
                Duration::from_secs(30),
                Duration::ZERO,
                None,
                None,
            ))
        };

        let key_shared_a = make_key(&node_a_cache, "shared_ns", "/items");
        let key_shared_b = make_key(&peer_cache, "shared_ns", "/items");
        let key_keep_a = make_key(&node_a_cache, "keep_ns", "/other");
        let key_keep_b = make_key(&peer_cache, "keep_ns", "/other");

        node_a_cache.insert(key_shared_a.clone(), sample_entry());
        peer_cache.insert(key_shared_b.clone(), sample_entry());
        node_a_cache.insert(key_keep_a.clone(), sample_entry());
        peer_cache.insert(key_keep_b.clone(), sample_entry());

        let mut post_headers = HeaderMap::new();
        post_headers.insert(
            header::ORIGIN,
            header::HeaderValue::from_static("https://127.0.0.1:8443"),
        );
        post_headers.insert(
            "sec-fetch-site",
            header::HeaderValue::from_static("same-origin"),
        );

        // Namespace purge via Admin propagates through InMemoryL2Cluster to peer_cache
        let ns_purge_uri: Uri =
            "https://127.0.0.1:8443/api/GetPraecoStatus?action=purge_cache&namespace=shared_ns"
                .parse()?;
        let ns_purge_resp = handle_admin_request_with_prefix(
            &ns_purge_uri,
            &Method::POST,
            &post_headers,
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(ns_purge_resp.status(), StatusCode::OK);
        assert!(node_a_cache.get(&key_shared_a).is_none());
        assert!(peer_cache.get(&key_shared_b).is_none());
        assert!(node_a_cache.get(&key_keep_a).is_some());
        assert!(peer_cache.get(&key_keep_b).is_some());

        // Global purge via Admin propagates to peer_cache as well
        let all_purge_uri: Uri =
            "https://127.0.0.1:8443/api/GetPraecoStatus?action=purge_cache".parse()?;
        let all_purge_resp = handle_admin_request_with_prefix(
            &all_purge_uri,
            &Method::POST,
            &post_headers,
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        assert_eq!(all_purge_resp.status(), StatusCode::OK);
        assert!(node_a_cache.get(&key_keep_a).is_none());
        assert!(peer_cache.get(&key_keep_b).is_none());

        // Open circuit breaker reports Open / code 3 in /status and /metrics
        let node_a_backend = node_a_holder.get().expect("node A backend stored");
        for _ in 0..5 {
            node_a_backend.circuit_breaker().record_failure();
        }
        let open_status_resp = handle_admin_request_with_prefix(
            &status_uri,
            &Method::GET,
            &HeaderMap::new(),
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        let open_json: serde_json::Value = serde_json::from_slice(
            &open_status_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )?;
        assert_eq!(open_json["cache"]["l2"]["circuit_state"], "Open");

        let open_metrics_resp = handle_admin_request_with_prefix(
            &metrics_uri,
            &Method::GET,
            &HeaderMap::new(),
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        let open_metrics_text = String::from_utf8(
            open_metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )?;
        assert!(open_metrics_text.contains("praeco_cache_l2_state 3\n"));

        // Shutting down global L2 returns status/metrics cleanly to Disabled / code 0
        shutdown_global_l2_cache().await;
        configure_global_response_cache(None);

        let off_status_resp = handle_admin_request_with_prefix(
            &status_uri,
            &Method::GET,
            &HeaderMap::new(),
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        let off_json: serde_json::Value = serde_json::from_slice(
            &off_status_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )?;
        assert_eq!(off_json["cache"]["l2"]["enabled"], false);
        assert_eq!(off_json["cache"]["l2"]["circuit_state"], "Disabled");
        assert_eq!(off_json["cache"]["l2"]["actor_health"], "disabled");

        let off_metrics_resp = handle_admin_request_with_prefix(
            &metrics_uri,
            &Method::GET,
            &HeaderMap::new(),
            Some(&srv),
            Some("/api/GetPraecoStatus"),
        );
        let off_metrics_text = String::from_utf8(
            off_metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )?;
        assert!(off_metrics_text.contains("praeco_cache_l2_state 0\n"));

        Ok(())
    }

    #[tokio::test]
    async fn test_admin_status_and_metrics_report_local_routes_without_ghost_upstreams()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::{BoxCloneSyncServiceExt, ServiceRegistry, SrvBody, SrvError, build_infallible_response};

        let mut registry = ServiceRegistry::new();
        let dummy = tower::service_fn(|_req: hyper::Request<SrvBody>| async {
            let body = http_body_util::Full::new(bytes::Bytes::from_static(b"ok"))
                .map_err(SrvError::from)
                .boxed();
            Ok::<_, SrvError>(build_infallible_response(StatusCode::OK, None, body))
        })
        .boxed_clone_sync();
        registry.register_service("orders_web", dummy)?;

        let tmp_dir = std::env::temp_dir().join(format!("praeco_admin_t06_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir)?;
        std::fs::write(tmp_dir.join("index.html"), b"ok")?;
        let tmp_str = tmp_dir.to_string_lossy().replace('\\', "\\\\");

        let router_toml = format!(
            r#"
            name = "hybrid_admin_router"
            enabled = true
            protocol = "http"
            service = "Router"
            authentication = "None"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = ["Rbac"]

            [rbac]
            "/*" = ["*"]
            "/_admin/*" = ["Admin"]

            [ReverseRoutes."/"]
            backend_type = "static_files"
            root_dir = "{tmp_str}"
            spa_fallback = true

            [ReverseRoutes."/old"]
            backend_type = "redirect"
            redirect_target = "/"

            [ReverseRoutes."/stub"]
            backend_type = "mock"
            mock_body = "pong"

            [ReverseRoutes."/api/orders/"]
            backend_type = "web"
            handler = "orders_web"

            [ReverseRoutes."/api/"]
            backend_type = "rest"
            upstreams = ["http://127.0.0.1:9099"]

            [ReverseRoutes."/_admin"]
            backend_type = "admin"

            [RouterParams]
            protocol = "http"
            "#
        );

        let web_toml = r#"
            name = "dedicated_web_srv"
            enabled = true
            protocol = "http"
            service = "Web"
            web_handler = "orders_web"
            authentication = "None"
            ip = "127.0.0.1"
            port = 8081

            [Layers]
            enabled = []
        "#;

        let mut router_srv: ServerConfig = toml::from_str(&router_toml)?;
        router_srv.finalize_with_registry(Some(&registry))?;
        let mut web_srv: ServerConfig = toml::from_str(web_toml)?;
        web_srv.finalize_with_registry(Some(&registry))?;
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // Verify JSON /status on the hybrid Router server
        let status_uri: Uri = "http://127.0.0.1:9090/status".parse()?;
        let status_resp = handle_admin_request(&status_uri, &Method::GET, &HeaderMap::new(), Some(&router_srv));
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status_json: serde_json::Value =
            serde_json::from_slice(&status_resp.into_body().collect().await.unwrap().to_bytes())?;

        // 5 non-admin routes (/, /old, /stub, /api/orders/, /api/), 1 upstream (http://127.0.0.1:9099/)
        assert_eq!(status_json["summary"]["total_routes"], 5);
        assert_eq!(status_json["summary"]["total_upstreams"], 1);

        let routes = status_json["servers"][0]["routes"].as_array().unwrap();
        let find_route = |prefix: &str| {
            routes
                .iter()
                .find(|r| r["prefix"] == prefix)
                .unwrap_or_else(|| panic!("missing route '{prefix}'"))
        };

        assert_eq!(find_route("/")["backend_type"], "static_files");
        assert_eq!(find_route("/")["strategy"], "Local");
        assert!(find_route("/")["upstreams"].as_array().unwrap().is_empty());

        assert_eq!(find_route("/old")["backend_type"], "redirect");
        assert_eq!(find_route("/old")["strategy"], "Local");
        assert!(find_route("/old")["upstreams"].as_array().unwrap().is_empty());

        assert_eq!(find_route("/stub")["backend_type"], "mock");
        assert_eq!(find_route("/stub")["strategy"], "Local");
        assert!(find_route("/stub")["upstreams"].as_array().unwrap().is_empty());

        assert_eq!(find_route("/api/orders/")["backend_type"], "web");
        assert_eq!(find_route("/api/orders/")["handler"], "orders_web");
        assert_eq!(find_route("/api/orders/")["strategy"], "Local");
        assert!(find_route("/api/orders/")["upstreams"].as_array().unwrap().is_empty());

        assert_eq!(find_route("/_admin")["backend_type"], "admin");
        assert_eq!(find_route("/_admin")["strategy"], "Local");
        assert!(find_route("/_admin")["upstreams"].as_array().unwrap().is_empty());

        assert_eq!(find_route("/api/")["backend_type"], "rest");
        assert_eq!(find_route("/api/")["upstreams"].as_array().unwrap().len(), 1);

        // Prometheus metrics emit upstream series ONLY for "/api/", never ghost entries for local routes
        let metrics_uri: Uri = "http://127.0.0.1:9090/metrics".parse()?;
        let metrics_resp = handle_admin_request(&metrics_uri, &Method::GET, &HeaderMap::new(), Some(&router_srv));
        let metrics_text = String::from_utf8(
            metrics_resp.into_body().collect().await.unwrap().to_bytes().to_vec(),
        )?;
        assert!(metrics_text.contains(r#"praeco_upstream_alive{server="hybrid_admin_router",route="/api/",upstream="http://127.0.0.1:9099/"}"#));
        for local_prefix in ["/api/orders/", "/old", "/stub", "/_admin", "route=\"/\""] {
            assert!(
                !metrics_text.contains(&format!("route=\"{local_prefix}\""))
                    && !metrics_text.contains(local_prefix),
                "unexpected upstream metric for local route {local_prefix} in:\n{metrics_text}"
            );
        }

        // Verify standalone Web server reports `web_handler`
        let web_status = collect_admin_status(Some(&web_srv));
        let web_srv_json = serde_json::to_value(&web_status.servers[0])?;
        assert_eq!(web_srv_json["service"], "Web");
        assert_eq!(web_srv_json["web_handler"], "orders_web");

        Ok(())
    }
}
