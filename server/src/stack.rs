//! # Service Stack Assembly & Stream Runners
//!
//! This module provides the core building blocks for assembling a server's
//! Tower middleware pipeline ([`build_service_stack`], [`apply_layers`]),
//! configuring TLS ([`build_rustls_config`], [`build_tunnel_tls_connector`]),
//! and serving HTTP/1.1, HTTP/2, and Yamux-tunneled connections over arbitrary
//! asynchronous streams ([`serve_http_connection`], [`serve_tls_connection`],
//! `run_tunnel_over_stream` (`relay` feature)).
//!
//! Keeping these functions in the library crate decouples protocol and
//! middleware orchestration from listener/signal management (`src/runner.rs`,
//! `src/server.rs`), enabling deterministic in-memory integration and
//! end-to-end testing via `tokio::io::duplex`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use http_body_util::BodyExt;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use rustls::ServerConfig as RustlsServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(feature = "relay")]
use tokio::io::AsyncWriteExt;
#[cfg(feature = "relay")]
use tokio::task::JoinSet;
#[cfg(feature = "relay")]
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;
use tower::Layer;
#[cfg(feature = "relay")]
use tracing::{Instrument, error};
use tracing::{Level, debug, info, info_span, trace, warn};

use crate::{
    BoxCloneSyncService, BoxCloneSyncServiceExt, BoxedCloneService, ConnectionHandler, SrvBody,
    SrvError,
    configuration::{
        AuthenticationMethod, CompiledAllowedPathes, CompiledRbac, LogLevel, MiddlewareLayer,
        RateLimiter, RouteBackendType, ServerConfig, ServerMetrics, ServiceType, TunnelConfig,
        UserRole,
    },
    middleware::{
        AdminService, CacheLayer, ConcurrencyLimitLayer, CountingLayer, DelayLayer, EchoService,
        InspectionLayer, IpFilterLayer, JwtAuthLayer, LoggerLayer, MaxPayloadLayer,
        PathSanitizerLayer, RbacLayer, RouterService, SecurityHeadersLayer, SimpleRateLimiterLayer,
        TimingLayer, TokenBucketRateLimiterLayer, TraceIdLayer,
        alt_svc::AltSvcLayer,
        compression::{SrvCompressionLayer, SrvDecompressionLayer},
        idp::IdpService,
        limit::GrpcStreamPolicy,
    },
    tls_conf::{
        PreservedTlsSessionState, extract_client_metadata_with_base, tls_config_preserving_sessions,
    },
};
#[cfg(feature = "relay")]
use crate::connection_tracker::{AcquireError, ConnectionTracker};

/// Wraps a `tower_http::services::ServeDir` (with or without fallback) into
/// Praeco's [`BoxedCloneService`] requirement.
pub fn wrap_serve_dir<S>(serve: S) -> BoxedCloneService
where
    S: tower::Service<
            hyper::Request<SrvBody>,
            Response = hyper::Response<tower_http::services::fs::ServeFileSystemResponseBody>,
        > + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
    S::Error: std::fmt::Display + 'static,
{
    /// Wraps `tower_http::services::ServeFileSystemResponseBody` (which is
    /// `Send` but not `Sync`) in a `std::sync::Mutex` so it satisfies the
    /// `BoxBody<Bytes, SrvError>` (`Send + Sync`) bound cleanly in 100% safe Rust.
    ///
    /// Because Hyper polls `poll_frame` through `Pin<&mut Self>`, `Mutex::get_mut`
    /// provides lock-free mutable access with zero runtime overhead.
    struct SyncWrapper<B>(std::sync::Mutex<B>);
    impl<B: hyper::body::Body + Unpin + Send> hyper::body::Body for SyncWrapper<B> {
        type Data = B::Data;
        type Error = B::Error;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            let wrapper = std::pin::Pin::into_inner(self);
            let inner = wrapper.0.get_mut().unwrap_or_else(|e| e.into_inner());
            std::pin::Pin::new(inner).poll_frame(cx)
        }

        fn is_end_stream(&self) -> bool {
            self.0
                .lock()
                .map(|b| b.is_end_stream())
                .unwrap_or(false)
        }

        fn size_hint(&self) -> hyper::body::SizeHint {
            self.0.lock().map(|b| b.size_hint()).unwrap_or_default()
        }
    }

    let svc = tower::service_fn(move |req: hyper::Request<SrvBody>| {
        let s = serve.clone();
        async move {
            use tower::ServiceExt;
            match s.oneshot(req).await {
                Ok(response) => {
                    let mapped = response.map(|b| {
                        SyncWrapper(std::sync::Mutex::new(b))
                            .map_err(|e| SrvError::from(e.to_string()))
                            .boxed()
                    });
                    Ok(mapped)
                }
                Err(e) => Err(SrvError::from(e.to_string())),
            }
        }
    });
    BoxCloneSyncService::new(svc)
}

/// Zero-cost `Sync` adapter for `tonic::body::Body` (which wraps `UnsyncBoxBody`),
/// allowing streaming gRPC responses to fit [`ServiceRespBody`] (`Send + Sync`).
#[cfg(feature = "grpc")]
struct TonicSyncBody<B>(std::sync::Mutex<B>);

#[cfg(feature = "grpc")]
impl<B> http_body::Body for TonicSyncBody<B>
where
    B: http_body::Body + Unpin + Send,
    B::Error: std::fmt::Display,
{
    type Data = B::Data;
    type Error = SrvError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let inner = self
            .get_mut()
            .0
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::pin::Pin::new(inner)
            .poll_frame(cx)
            .map_err(|e| SrvError::Other(e.to_string()))
    }

    fn is_end_stream(&self) -> bool {
        self.0
            .lock()
            .map(|b| b.is_end_stream())
            .unwrap_or(false)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.0
            .lock()
            .map(|b| b.size_hint())
            .unwrap_or_default()
    }
}

/// Adapts a `tonic::service::Routes` router into a [`BoxedCloneService`] compatible
/// with [`build_service_stack_with_base`] and [`apply_layers`].
///
/// Maps Praeco's `PayloadTooLarge` and `DecompressionLimitExceeded` errors to gRPC
/// `RESOURCE_EXHAUSTED` (status code 8) and streams response bodies via an internal
/// `Sync` adapter without full-message buffering.
#[cfg(feature = "grpc")]
pub fn wrap_tonic_routes(routes: tonic::service::Routes) -> BoxedCloneService {
    use tower::Service;

    let svc = routes.prepare();
    tower::service_fn(move |req: hyper::Request<SrvBody>| {
        let mut svc = svc.clone();
        async move {
            let (parts, body) = req.into_parts();
            let tonic_body = tonic::body::Body::new(body.map_err(|e| match e {
                SrvError::PayloadTooLarge { .. } | SrvError::DecompressionLimitExceeded { .. } => {
                    tonic::Status::resource_exhausted(e.to_string())
                }
                SrvError::ClientAborted(msg) => tonic::Status::cancelled(msg),
                other => tonic::Status::internal(other.to_string()),
            }));
            let tonic_req = hyper::Request::from_parts(parts, tonic_body);

            let res = svc.call(tonic_req).await.unwrap_or_else(|e| match e {});
            let (res_parts, res_body) = res.into_parts();
            let boxed_resp: crate::ServiceRespBody =
                TonicSyncBody(std::sync::Mutex::new(res_body)).boxed();
            Ok::<_, SrvError>(hyper::Response::from_parts(res_parts, boxed_resp))
        }
    })
    .boxed_clone_sync()
}

/// Wraps an arbitrary custom `base_service` (e.g. a `wrap_tonic_routes`-adapted `tonic`
/// server) with Praeco's complete middleware pipeline: configured [`apply_layers`],
/// mandatory [`PathSanitizerLayer`], OpenTelemetry parent-context `TraceLayer`, and
/// [`ServerMetrics`] request/response telemetry.
///
/// # Errors
///
/// Returns [`SrvError::Other`] if the configuration is not finalized (e.g. missing
/// `compiled_allowed_pathes` or `static_name`) or if any middleware fails to initialize.
#[tracing::instrument(skip_all, fields(server = %server_config.name), err)]
pub fn build_service_stack_with_base(
    server_config: &Arc<ServerConfig>,
    base_service: BoxedCloneService,
) -> Result<BoxedCloneService, SrvError> {
    build_service_stack_internal(
        server_config,
        base_service,
        GrpcStreamPolicy::AllowAnyGrpcContentType,
        #[cfg(feature = "cache-l2-dragonfly")]
        None,
    )
}

/// Like [`build_service_stack_with_base`], but binds every configured `Cache` layer
/// in the stack to an explicit [`SharedResponseCache`](crate::SharedResponseCache)
/// instead of the process-wide global cache singleton (useful for multi-node L1+L2 tests).
///
/// # Errors
///
/// Returns [`SrvError::Other`] if the configuration is not finalized or any layer fails.
#[cfg(feature = "cache-l2-dragonfly")]
#[tracing::instrument(skip_all, fields(server = %server_config.name), err)]
pub fn build_service_stack_with_base_and_cache(
    server_config: &Arc<ServerConfig>,
    base_service: BoxedCloneService,
    custom_cache: Arc<crate::SharedResponseCache>,
) -> Result<BoxedCloneService, SrvError> {
    build_service_stack_internal(
        server_config,
        base_service,
        GrpcStreamPolicy::AllowAnyGrpcContentType,
        Some(custom_cache),
    )
}

fn build_service_stack_internal(
    server_config: &Arc<ServerConfig>,
    base_service: BoxedCloneService,
    grpc_stream_policy: GrpcStreamPolicy,
    #[cfg(feature = "cache-l2-dragonfly")] custom_cache: Option<Arc<crate::SharedResponseCache>>,
) -> Result<BoxedCloneService, SrvError> {
    let layers = server_config
        .layers
        .build_middleware_layers(&server_config.name)
        .map_err(|e| SrvError::Other(e.to_string()))?;

    let compiled_allowed_pathes = server_config
        .compiled_allowed_pathes
        .as_ref()
        .ok_or_else(|| {
            SrvError::Other(format!(
                "Server '{}': Compiled paths missing (did you call ServerConfig::finalize?)",
                server_config.name
            ))
        })?;

    let static_name = server_config
        .static_name
        .ok_or_else(|| SrvError::Other(format!("{}: static_name missing", server_config.name)))?;

    let logger_level = server_config.effective_logger_level();
    let has_outer_sanitizer = sanitizer_precedes_security_layers(&layers);
    let applied = apply_layers_internal(
        base_service,
        layers,
        static_name,
        compiled_allowed_pathes.clone(),
        server_config.port.unwrap_or(0),
        Arc::new(server_config.oid_mapping.clone()),
        &grpc_stream_policy,
        server_config.compiled_rbac.clone(),
        matches!(server_config.authentication, AuthenticationMethod::OptionalJwt),
        logger_level,
        #[cfg(feature = "cache-l2-dragonfly")]
        custom_cache,
    )?;

    // Security: Enforce RFC 3986 path canonicalization and reject traversal/illegal encodings
    // before any path-consuming security middleware (IpFilter, RateLimiter, JwtAuth, Inspection).
    let sanitized = if has_outer_sanitizer {
        applied
    } else {
        PathSanitizerLayer::new(static_name)
            .layer(applied)
            .boxed_clone_sync()
    };

    use tower_http::trace::{DefaultOnResponse, OnResponse, TraceLayer};

    let default_on_response = DefaultOnResponse::new().level(Level::INFO);
    let req_metrics = ServerMetrics::for_server(static_name);
    let resp_metrics = Arc::clone(&req_metrics);
    let traced = tower::ServiceBuilder::new()
        .map_response(|res: hyper::Response<_>| {
            res.map(|b| http_body_util::BodyExt::map_err(b, SrvError::from).boxed())
        })
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(move |request: &hyper::Request<_>| {
                    req_metrics
                        .total_requests
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if !tracing::enabled!(Level::INFO) {
                        return tracing::Span::none();
                    }
                    let path = request.uri().path();
                    let method = request.method();
                    let safe_uri = crate::middleware::logger::sanitize_uri(request.uri());
                    let span = info_span!(
                        "request",
                        server = %static_name,
                        otel.name = %format_args!("{method} {path}"),
                        http.method = %method,
                        http.uri = %safe_uri,
                        traceparent = tracing::field::Empty
                    );
                    opentelemetry::global::get_text_map_propagator(|propagator| {
                        use opentelemetry::trace::TraceContextExt;
                        use tracing_opentelemetry::OpenTelemetrySpanExt;
                        let parent_cx = propagator.extract(
                            &opentelemetry_http::HeaderExtractor(request.headers()),
                        );
                        if parent_cx.span().span_context().is_valid() {
                            let _ = span.set_parent(parent_cx);
                        } else {
                            let _ = span.set_parent(opentelemetry::Context::new());
                        }
                    });
                    span
                })
                .on_response(
                    move |response: &hyper::Response<_>,
                          latency: Duration,
                          span: &tracing::Span| {
                        resp_metrics.record_completed_response(
                            response.status().as_u16(),
                            latency.as_millis() as u64,
                        );
                        if resp_metrics.allows_server_log_level(Level::INFO) {
                            default_on_response.on_response(response, latency, span);
                        }
                    },
                ),
        )
        .service(sanitized);

    Ok(traced.boxed_clone_sync())
}

fn derive_grpc_stream_policy(server_config: &ServerConfig) -> GrpcStreamPolicy {
    match server_config.service {
        ServiceType::Router => {
            let grpc_prefixes: Vec<String> = server_config
                .parsed_routes
                .iter()
                .filter(|r| r.backend_type == RouteBackendType::GrpcPassthrough)
                .map(|r| r.prefix.clone())
                .collect();
            if grpc_prefixes.is_empty() {
                GrpcStreamPolicy::Disabled
            } else {
                GrpcStreamPolicy::AllowPrefixes(Arc::from(grpc_prefixes))
            }
        }
        ServiceType::Echo
        | ServiceType::Admin
        | ServiceType::Idp
        | ServiceType::StaticFiles
        | ServiceType::Web => {
            GrpcStreamPolicy::Disabled
        }
    }
}

/// Builds a [`BoxedCloneService`] serving files from `root_dir` via `ServeDir`,
/// optionally falling back to `<root_dir>/<index_file>` for SPA routing.
pub(crate) fn build_static_files_service(
    root_dir: &str,
    fallback_to_index: bool,
    index_file: &str,
) -> BoxedCloneService {
    let serve_dir = tower_http::services::ServeDir::new(root_dir)
        .append_index_html_on_directories(index_file == "index.html");

    if fallback_to_index {
        let index_path = std::path::Path::new(root_dir).join(index_file);
        let fallback = serve_dir.fallback(tower_http::services::ServeFile::new(index_path));
        wrap_serve_dir(fallback)
    } else {
        wrap_serve_dir(serve_dir)
    }
}

fn build_builtin_base_service(
    server_config: &Arc<ServerConfig>,
    static_name: &'static str,
    registry: Option<&crate::ServiceRegistry>,
) -> Result<BoxedCloneService, SrvError> {
    match server_config.service {
        ServiceType::Echo => Ok(EchoService::new(static_name).boxed_clone_sync()),
        ServiceType::Router => RouterService::new_with_registry(server_config.clone(), registry)
            .map_err(|e| SrvError::Other(e.to_string()))
            .map(|r| r.boxed_clone_sync()),
        ServiceType::Admin => Ok(AdminService::new(Some(server_config.clone())).boxed_clone_sync()),
        ServiceType::Idp => {
            let params = server_config
                .idp_params
                .as_ref()
                .ok_or_else(|| SrvError::Other(format!("{}: IdpParams missing", server_config.name)))?
                .clone();
            let idp_service = IdpService::new(params, static_name)
                .map_err(|e| SrvError::Other(e.to_string()))?;
            Ok(BoxCloneSyncService::new(idp_service))
        }
        ServiceType::StaticFiles => {
            let params = server_config
                .static_files_params
                .as_ref()
                .ok_or_else(|| {
                    SrvError::Other(format!("{}: StaticFilesParams missing", server_config.name))
                })?
                .clone();

            let abs_root = std::fs::canonicalize(&params.root)
                .unwrap_or_else(|_| std::path::PathBuf::from(&params.root));

            info!(
                "Static File Server '{}' serving from: {} (fallback_to_index: {})",
                server_config.name,
                abs_root.display(),
                params.fallback_to_index
            );

            Ok(build_static_files_service(
                &params.root,
                params.fallback_to_index,
                "index.html",
            ))
        }
        ServiceType::Web => {
            let handler_name = server_config.web_handler.as_deref().ok_or_else(|| {
                SrvError::Other(format!(
                    "{}: Service 'Web' requires 'web_handler'",
                    server_config.name
                ))
            })?;
            let reg = registry.ok_or_else(|| {
                SrvError::Other(format!(
                    "{}: Service 'Web' (handler '{}') requires a ServiceRegistry; use build_service_stack_with_registry",
                    server_config.name, handler_name
                ))
            })?;
            let entry = reg.get(handler_name).ok_or_else(|| {
                SrvError::Other(format!(
                    "{}: Web handler '{}' is not registered in ServiceRegistry",
                    server_config.name, handler_name
                ))
            })?;
            Ok(entry.cloned_service())
        }
    }
}

fn build_service_stack_opt_registry(
    server_config: &Arc<ServerConfig>,
    registry: Option<&crate::ServiceRegistry>,
    #[cfg(feature = "cache-l2-dragonfly")] custom_cache: Option<Arc<crate::SharedResponseCache>>,
) -> Result<BoxedCloneService, SrvError> {
    let static_name = server_config
        .static_name
        .ok_or_else(|| SrvError::Other(format!("{}: static_name missing", server_config.name)))?;

    let base_service = build_builtin_base_service(server_config, static_name, registry)?;
    let grpc_stream_policy = derive_grpc_stream_policy(server_config);
    build_service_stack_internal(
        server_config,
        base_service,
        grpc_stream_policy,
        #[cfg(feature = "cache-l2-dragonfly")]
        custom_cache,
    )
}

/// Builds the complete `tower::Service` stack for a single server instance.
///
/// This function takes a finalized [`ServerConfig`] and constructs a [`BoxedCloneService`]
/// by instantiating the built-in base service selected by `server_config.service`
/// (`Echo`, `Router`, `Admin`, `Idp`, or `StaticFiles`) and delegating to
/// [`build_service_stack_with_base`], which wraps it with all configured middleware layers
/// via [`apply_layers`], enforces RFC 3986 path canonicalization via [`PathSanitizerLayer`],
/// and attaches OpenTelemetry request tracing and [`ServerMetrics`] telemetry.
///
/// For `service = "Web"` or `Router` configs containing `backend_type = "web"` routes,
/// use [`build_service_stack_with_registry`] instead.
///
/// # Errors
///
/// Returns [`SrvError::Other`] if the configuration is not finalized (e.g. missing
/// `compiled_allowed_pathes` or `static_name`), if `service = "Web"` or a `"web"` route is
/// used without a registry, or if any middleware/service fails to initialize.
#[tracing::instrument(skip_all, fields(server = %server_config.name), err)]
pub fn build_service_stack(server_config: &Arc<ServerConfig>) -> Result<BoxedCloneService, SrvError> {
    build_service_stack_opt_registry(
        server_config,
        None,
        #[cfg(feature = "cache-l2-dragonfly")]
        None,
    )
}

/// Like [`build_service_stack`], resolving `service = "Web"` handlers and
/// `backend_type = "web"` routes from the supplied [`ServiceRegistry`](crate::ServiceRegistry).
///
/// Registry lookups happen strictly once during stack assembly so request handling
/// pays zero registry-lookup overhead.
///
/// # Errors
///
/// Returns [`SrvError::Other`] if the configuration is not finalized, a referenced
/// handler is missing from `registry` (fail-closed), or any middleware/service fails
/// to initialize.
#[tracing::instrument(skip_all, fields(server = %server_config.name), err)]
pub fn build_service_stack_with_registry(
    server_config: &Arc<ServerConfig>,
    registry: &crate::ServiceRegistry,
) -> Result<BoxedCloneService, SrvError> {
    build_service_stack_opt_registry(
        server_config,
        Some(registry),
        #[cfg(feature = "cache-l2-dragonfly")]
        None,
    )
}

/// Like [`build_service_stack`], but binds every configured `Cache` layer in the stack
/// to `custom_cache` instead of the process-wide singleton (useful for multi-node L1+L2 tests).
///
/// # Errors
///
/// Returns [`SrvError::Other`] if the configuration is not finalized or any layer fails.
#[cfg(feature = "cache-l2-dragonfly")]
#[tracing::instrument(skip_all, fields(server = %server_config.name), err)]
pub fn build_service_stack_with_cache(
    server_config: &Arc<ServerConfig>,
    custom_cache: Arc<crate::SharedResponseCache>,
) -> Result<BoxedCloneService, SrvError> {
    build_service_stack_opt_registry(server_config, None, Some(custom_cache))
}

/// Like [`build_service_stack_with_registry`], but binds every configured `Cache` layer
/// in the stack to `custom_cache` instead of the process-wide singleton.
///
/// # Errors
///
/// Returns [`SrvError::Other`] if the configuration is not finalized, a referenced
/// handler is missing from `registry`, or any middleware/service fails to initialize.
#[cfg(feature = "cache-l2-dragonfly")]
#[tracing::instrument(skip_all, fields(server = %server_config.name), err)]
pub fn build_service_stack_with_registry_and_cache(
    server_config: &Arc<ServerConfig>,
    registry: &crate::ServiceRegistry,
    custom_cache: Arc<crate::SharedResponseCache>,
) -> Result<BoxedCloneService, SrvError> {
    build_service_stack_opt_registry(server_config, Some(registry), Some(custom_cache))
}

/// Applies the configured middleware layers to the base service.
///
/// Layers are applied in reverse order (outside-in execution flow), so the first
/// layer in `layers` becomes the outermost wrapper around `service`.
/// Pass `compiled_rbac` when `MiddlewareLayer::Rbac` is included in `layers`.
///
/// # Errors
///
/// Returns [`SrvError::Other`] if any layer has invalid parameters (such as zero
/// rate-limit rates or invalid CIDR blocks), or if `MiddlewareLayer::Rbac` is enabled
/// without `compiled_rbac`.
#[tracing::instrument(skip_all, fields(server = %server_name), err)]
pub fn apply_layers(
    service: BoxedCloneService,
    layers: Vec<MiddlewareLayer>,
    server_name: &'static str,
    compiled_allowed_pathes: Arc<CompiledAllowedPathes>,
    compiled_rbac: Option<Arc<CompiledRbac>>,
    server_port: u16,
    oid_mapping: Arc<HashMap<String, UserRole>>,
) -> Result<BoxedCloneService, SrvError> {
    apply_layers_internal(
        service,
        layers,
        server_name,
        compiled_allowed_pathes,
        server_port,
        oid_mapping,
        &GrpcStreamPolicy::AllowAnyGrpcContentType,
        compiled_rbac,
        false,
        None,
        #[cfg(feature = "cache-l2-dragonfly")]
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_layers_internal(
    service: BoxedCloneService,
    layers: Vec<MiddlewareLayer>,
    server_name: &'static str,
    compiled_allowed_pathes: Arc<CompiledAllowedPathes>,
    server_port: u16,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    grpc_stream_policy: &GrpcStreamPolicy,
    compiled_rbac: Option<Arc<CompiledRbac>>,
    optional_jwt: bool,
    logger_level: Option<LogLevel>,
    #[cfg(feature = "cache-l2-dragonfly")] custom_cache: Option<Arc<crate::SharedResponseCache>>,
) -> Result<BoxedCloneService, SrvError> {
    let compression_enabled = layers
        .iter()
        .any(|l| matches!(l, MiddlewareLayer::Compression));
    let mut svc = service;
    for layer in layers.into_iter().rev() {
        svc = match layer {
            MiddlewareLayer::TraceId => TraceIdLayer::new().layer(svc).boxed_clone_sync(),
            MiddlewareLayer::Timing => TimingLayer::new(server_name).layer(svc).boxed_clone_sync(),
            MiddlewareLayer::Counter => CountingLayer::new(server_name).layer(svc).boxed_clone_sync(),
            MiddlewareLayer::Logger => LoggerLayer::with_level(server_name, logger_level)
                .layer(svc)
                .boxed_clone_sync(),
            MiddlewareLayer::PathSanitizer => PathSanitizerLayer::new(server_name)
                .layer(svc)
                .boxed_clone_sync(),
            MiddlewareLayer::Inspection => {
                InspectionLayer::new(compiled_allowed_pathes.clone(), server_name)
                    .layer(svc)
                    .boxed_clone_sync()
            }
            MiddlewareLayer::Rbac => {
                let rules = compiled_rbac.clone().ok_or_else(|| {
                    SrvError::Other(format!(
                        "{server_name}: Layer 'Rbac' enabled, but compiled_rbac is missing (did you call ServerConfig::finalize with [Server.rbac]?)"
                    ))
                })?;
                RbacLayer::new(rules, server_name)
                    .layer(svc)
                    .boxed_clone_sync()
            }
            MiddlewareLayer::Delay(micros) => {
                DelayLayer::new(Duration::from_micros(micros), server_name)
                    .layer(svc)
                    .boxed_clone_sync()
            }
            MiddlewareLayer::JwtAuth(cfg) => {
                let layer = JwtAuthLayer::new(
                    cfg.jwt_public_keys.clone(),
                    server_name,
                    oid_mapping.clone(),
                    cfg.cookie_fallback.clone(),
                    cfg.redirect_on_failure.clone(),
                    cfg.expected_issuer.clone(),
                    cfg.expected_audience.clone(),
                )
                .map_err(|e| SrvError::Other(e.to_string()))?
                .with_revoke_on_paths(cfg.revoke_on_paths.clone())
                .with_require_jti(cfg.require_jti)
                .with_max_token_lifetime_seconds(
                    (cfg.max_token_lifetime_seconds > 0).then_some(cfg.max_token_lifetime_seconds),
                )
                .with_optional(optional_jwt || cfg.optional);
                layer.layer(svc).boxed_clone_sync()
            }
            MiddlewareLayer::RateLimiter(RateLimiter::Simple(cfg)) => {
                if cfg.requests_per_second == 0 {
                    return Err(SrvError::Other(format!(
                        "{server_name}: RateLimiter requests_per_second must be > 0"
                    )));
                }
                let dur = Duration::from_secs_f32(1.0 / cfg.requests_per_second as f32);
                SimpleRateLimiterLayer::with_config(
                    dur,
                    cfg.key_by,
                    cfg.max_entries,
                    Duration::from_secs(cfg.ttl_seconds),
                    server_name,
                )
                .with_trust_forwarded_headers(cfg.trust_forwarded_headers)
                .with_trusted_proxy_hops(cfg.trusted_proxy_hops)
                .layer(svc)
                .boxed_clone_sync()
            }
            MiddlewareLayer::RateLimiter(RateLimiter::TokenBucket(cfg)) => {
                if cfg.max_capacity == 0 || cfg.refill == 0 || cfg.duration_micros == 0 {
                    return Err(SrvError::Other(format!(
                        "{server_name}: TokenBucketRateLimiter parameters must all be > 0"
                    )));
                }
                TokenBucketRateLimiterLayer::with_config(
                    cfg.max_capacity,
                    cfg.refill,
                    Duration::from_micros(cfg.duration_micros),
                    cfg.key_by,
                    cfg.max_entries,
                    Duration::from_secs(cfg.ttl_seconds),
                    server_name,
                )
                .with_trust_forwarded_headers(cfg.trust_forwarded_headers)
                .with_trusted_proxy_hops(cfg.trusted_proxy_hops)
                .layer(svc)
                .boxed_clone_sync()
            }
            MiddlewareLayer::ConcurrencyLimit(cfg) => {
                if cfg.max_concurrent_requests == 0 {
                    return Err(SrvError::Other(format!(
                        "{server_name}: ConcurrencyLimit max_concurrent_requests must be > 0"
                    )));
                }
                ConcurrencyLimitLayer::with_config(
                    cfg.max_concurrent_requests,
                    cfg.load_shed,
                    cfg.queue_timeout_ms.map(Duration::from_millis),
                    server_name,
                )
                .layer(svc)
                .boxed_clone_sync()
            }
            MiddlewareLayer::Compression => SrvCompressionLayer::new(server_name)
                .layer(svc)
                .boxed_clone_sync(),
            MiddlewareLayer::Decompression(max_bytes) => {
                SrvDecompressionLayer::new(server_name, max_bytes)
                    .layer(svc)
                    .boxed_clone_sync()
            }
            MiddlewareLayer::MaxPayload(max_bytes) => MaxPayloadLayer::new(max_bytes, server_name)
                .with_grpc_stream_policy(grpc_stream_policy.clone())
                .layer(svc)
                .boxed_clone_sync(),
            MiddlewareLayer::AltSvc => AltSvcLayer::new(server_port).layer(svc).boxed_clone_sync(),
            MiddlewareLayer::Cors(cfg) => {
                let origins: Vec<hyper::http::HeaderValue> = cfg
                    .allowed_origins
                    .iter()
                    .filter_map(|o| o.parse().ok())
                    .collect();
                let methods: Vec<hyper::http::Method> = cfg
                    .allowed_methods
                    .iter()
                    .filter_map(|m| m.parse().ok())
                    .collect();
                let headers: Vec<hyper::http::header::HeaderName> = cfg
                    .allowed_headers
                    .iter()
                    .filter_map(|h| h.parse().ok())
                    .collect();

                let is_any_origin = cfg.allowed_origins.iter().any(|o| o == "*");
                let is_any_method = cfg.allowed_methods.iter().any(|m| m == "*");
                let is_any_header = cfg.allowed_headers.iter().any(|h| h == "*");

                if cfg.allow_credentials && (is_any_origin || is_any_method || is_any_header) {
                    return Err(SrvError::Other(format!(
                        "{server_name}: CORS allow_credentials cannot be true when allowed_origins, allowed_methods, or allowed_headers contains '*'"
                    )));
                }

                macro_rules! apply_cors {
                    ($cors:expr) => {
                        $cors
                            .allow_credentials(cfg.allow_credentials)
                            .layer(svc)
                            .boxed_clone_sync()
                    };
                }

                match (is_any_origin, is_any_method, is_any_header) {
                    (true, true, true) => apply_cors!(
                        tower_http::cors::CorsLayer::new()
                            .allow_origin(tower_http::cors::Any)
                            .allow_methods(tower_http::cors::Any)
                            .allow_headers(tower_http::cors::Any)
                    ),
                    (true, true, false) => apply_cors!(
                        tower_http::cors::CorsLayer::new()
                            .allow_origin(tower_http::cors::Any)
                            .allow_methods(tower_http::cors::Any)
                            .allow_headers(headers)
                    ),
                    (true, false, true) => apply_cors!(
                        tower_http::cors::CorsLayer::new()
                            .allow_origin(tower_http::cors::Any)
                            .allow_methods(methods)
                            .allow_headers(tower_http::cors::Any)
                    ),
                    (true, false, false) => apply_cors!(
                        tower_http::cors::CorsLayer::new()
                            .allow_origin(tower_http::cors::Any)
                            .allow_methods(methods)
                            .allow_headers(headers)
                    ),
                    (false, true, true) => apply_cors!(
                        tower_http::cors::CorsLayer::new()
                            .allow_origin(origins)
                            .allow_methods(tower_http::cors::Any)
                            .allow_headers(tower_http::cors::Any)
                    ),
                    (false, true, false) => apply_cors!(
                        tower_http::cors::CorsLayer::new()
                            .allow_origin(origins)
                            .allow_methods(tower_http::cors::Any)
                            .allow_headers(headers)
                    ),
                    (false, false, true) => apply_cors!(
                        tower_http::cors::CorsLayer::new()
                            .allow_origin(origins)
                            .allow_methods(methods)
                            .allow_headers(tower_http::cors::Any)
                    ),
                    (false, false, false) => apply_cors!(
                        tower_http::cors::CorsLayer::new()
                            .allow_origin(origins)
                            .allow_methods(methods)
                            .allow_headers(headers)
                    ),
                }
            }
            MiddlewareLayer::SecurityHeaders(cfg) => {
                SecurityHeadersLayer::new(cfg).layer(svc).boxed_clone_sync()
            }
            MiddlewareLayer::IpFilter(cfg) => {
                let layer = IpFilterLayer::from_cidr_strings(
                    &cfg.allow_cidrs,
                    &cfg.deny_cidrs,
                    cfg.trust_forwarded_headers,
                    server_name,
                )
                .map_err(|e| SrvError::Other(e.to_string()))?
                .with_trusted_proxy_hops(cfg.trusted_proxy_hops);
                layer.layer(svc).boxed_clone_sync()
            }
            MiddlewareLayer::Cache(rules) => {
                let layer = CacheLayer::new(rules, server_name)
                    .with_precompression(compression_enabled);
                #[cfg(feature = "cache-l2-dragonfly")]
                let layer = match custom_cache.clone() {
                    Some(c) => layer.with_cache(c),
                    None => layer,
                };
                layer.layer(svc).boxed_clone_sync()
            }
        };
    }
    Ok(svc)
}

/// Builds the [`RustlsServerConfig`] for a given [`ServerConfig`].
///
/// Loads the server certificate chain and private key, and—if client certificate
/// authentication (`ClientCert` or `OptionalClientCert`) is configured—also loads
/// the client CA root store and optional CRL.
///
/// # Errors
///
/// Returns [`SrvError::Other`] if required certificate paths are missing or invalid.
#[tracing::instrument(skip_all, fields(server = %config.name), err)]
pub fn build_rustls_config(config: &ServerConfig) -> Result<RustlsServerConfig, SrvError> {
    build_rustls_config_preserving_sessions(config, None).map(|(cfg, _)| cfg)
}

/// Like [`build_rustls_config`], but preserves TLS session caches and ticket keys from
/// `previous` when client authentication mode, session settings, and loaded client
/// CA/CRL DER bytes are unchanged across a hot-reload (`P2-08`).
///
/// # Errors
///
/// Returns [`SrvError::Other`] if required certificate paths are missing or invalid.
#[tracing::instrument(skip_all, fields(server = %config.name), err)]
pub fn build_rustls_config_preserving_sessions(
    config: &ServerConfig,
    previous: Option<&PreservedTlsSessionState>,
) -> Result<(RustlsServerConfig, PreservedTlsSessionState), SrvError> {
    let server_certs = config.server_certs.as_ref().ok_or_else(|| {
        SrvError::Other(format!("{}: HTTPS enabled but no server_certs", config.name))
    })?;

    let client_certs = if config.authentication == AuthenticationMethod::ClientCert
        || config.authentication == AuthenticationMethod::OptionalClientCert
    {
        Some(config.client_certs.as_deref().ok_or_else(|| {
            SrvError::Other(format!("{}: mTLS enabled but no client_certs", config.name))
        })?)
    } else {
        None
    };

    let static_name = config
        .static_name
        .ok_or_else(|| SrvError::Other(format!("{}: static_name missing", config.name)))?;

    tls_config_preserving_sessions(
        static_name,
        server_certs,
        client_certs,
        config.authentication,
        previous,
    )
    .map_err(|e| SrvError::Other(e.to_string()))
}

/// Builds the outbound mTLS [`tokio_rustls::TlsConnector`] used by Praeco to
/// authenticate with the Relay Server's Control Plane.
///
/// # Errors
///
/// Returns [`SrvError::Other`] if the CA certificate, client certificate chain,
/// or client private key cannot be loaded.
#[tracing::instrument(skip_all, fields(sni = %tunnel.sni_domain), err)]
pub fn build_tunnel_tls_connector(
    tunnel: &TunnelConfig,
) -> Result<tokio_rustls::TlsConnector, SrvError> {
    use rustls::pki_types::pem::PemObject;

    let mut root_store = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_file_iter(&tunnel.ca_cert_path)
        .map_err(|e| SrvError::Other(format!("Failed to open tunnel CA cert: {e}")))?
    {
        let cert =
            cert.map_err(|e| SrvError::Other(format!("Failed to parse tunnel CA cert: {e}")))?;
        root_store
            .add(cert)
            .map_err(|e| SrvError::Other(format!("Failed to add tunnel CA cert: {e}")))?;
    }

    let certs: Vec<rustls::pki_types::CertificateDer> =
        rustls::pki_types::CertificateDer::pem_file_iter(&tunnel.client_cert_path)
            .map_err(|e| SrvError::Other(format!("Failed to open tunnel client cert: {e}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| SrvError::Other(format!("Failed to parse tunnel client cert: {e}")))?;

    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&tunnel.client_key_path)
        .map_err(|e| SrvError::Other(format!("Failed to load tunnel client key: {e}")))?;

    let client_config =
        rustls::ClientConfig::builder_with_provider(crate::tls_conf::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                SrvError::Other(format!(
                    "Failed to configure tunnel TLS protocol versions: {e}"
                ))
            })?
            .with_root_certificates(root_store)
            .with_client_auth_cert(certs, key)
            .map_err(|e| SrvError::Other(format!("Failed to build tunnel TLS client config: {e}")))?;

    Ok(tokio_rustls::TlsConnector::from(Arc::new(client_config)))
}

/// Resolves the client address of a freshly accepted tunneled (Yamux) stream.
///
/// * `use_proxy_protocol == false`: the peer is unknown and attributed to `0.0.0.0:0`.
/// * `use_proxy_protocol == true`: a valid HAProxy PROXY v2 header is **mandatory**. A
///   stream that does not start with one (wrong magic, truncated, I/O error or timeout)
///   yields `None` and must be dropped by the caller (fail-closed).
///
/// A PROXY v2 `LOCAL` command (no address) is accepted and attributed to `0.0.0.0:0`.
pub async fn resolve_tunnel_peer<S>(
    mut stream: S,
    use_proxy_protocol: bool,
    server_name: &str,
) -> Option<(SocketAddr, S)>
where
    S: AsyncRead + Unpin,
{
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
    if !use_proxy_protocol {
        return Some((unspecified, stream));
    }

    let pp_result = tokio::time::timeout(
        Duration::from_secs(5),
        common::proxy_protocol::read_proxy_v2(&mut stream),
    )
    .await;

    match pp_result {
        Ok(Ok(Some(addr))) => Some((addr, stream)),
        Ok(Ok(None)) => Some((unspecified, stream)),
        Ok(Err(common::proxy_protocol::ProxyProtocolError::InvalidMagic(_prefix))) => {
            warn!(
                "{}: Rejecting tunneled connection: proxy_protocol is enabled but stream did not start with a valid PROXY v2 header",
                server_name
            );
            None
        }
        Ok(Err(e)) => {
            warn!(
                "{}: Failed to read PROXY-Protocol header: {}",
                server_name, e
            );
            None
        }
        Err(_) => {
            warn!("{}: PROXY-Protocol read timed out", server_name);
            None
        }
    }
}

/// Serves an HTTP/1.1 or HTTP/2 connection over an arbitrary asynchronous stream
/// using Praeco's hardened connection settings and graceful shutdown handling.
pub async fn serve_http_connection<S>(
    stream: S,
    handler: ConnectionHandler,
    cancel_token: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = auto::Builder::new(TokioExecutor::new());
    // Timeout: drop clients that take too long to send HTTP/1 headers
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10));
    // Timeout: detect dead HTTP/2 connections via keep-alive pings + hardened limits
    builder
        .http2()
        .timer(TokioTimer::new())
        .initial_stream_window_size(1024 * 1024)
        .max_concurrent_streams(128)
        .max_pending_accept_reset_streams(Some(20))
        .max_header_list_size(65536)
        .max_frame_size(16384)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(10));

    let conn = builder.serve_connection(TokioIo::new(stream), handler);
    let mut conn = std::pin::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => { let _ = res; },
        _ = cancel_token.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

/// Returns `true` for benign peer disconnects before TLS handshake completion
/// (for example speculative browser preconnects or HTTP/2 connection pooling drops).
fn is_benign_tls_handshake_disconnect(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
    )
}

/// Logs TLS handshake failures at `debug` for benign peer disconnects and `warn` otherwise.
fn log_tls_handshake_error(server_name: &str, peer_addr: SocketAddr, err: &std::io::Error) {
    if is_benign_tls_handshake_disconnect(err) {
        debug!("{}: TLS handshake closed by peer ({}): {}", server_name, peer_addr, err);
    } else {
        warn!("{}: TLS handshake failed ({}): {}", server_name, peer_addr, err);
    }
}

/// Records PQC/classical/resumed TLS handshake counters in [`ServerMetrics`] and, when
/// `target: "praeco::tls"` is enabled at `INFO`, logs the negotiated TLS parameters.
fn log_server_tls_negotiation(
    server_name: &str,
    peer_addr: SocketAddr,
    session: &rustls::ServerConnection,
) {
    let is_pqc = session
        .negotiated_key_exchange_group()
        .is_some_and(|kx| common::is_pqc_kx_group(kx.name()));
    let is_resumed = matches!(session.handshake_kind(), Some(rustls::HandshakeKind::Resumed));
    crate::configuration::ServerMetrics::record_tls_handshake(server_name, is_pqc, is_resumed);

    if !ServerMetrics::for_server(server_name).allows_server_log_level(Level::INFO)
        || !tracing::enabled!(target: "praeco::tls", Level::INFO)
    {
        return;
    }
    let tls = common::TlsNegotiationSummary::from_common_state(session);
    info!(
        target: "praeco::tls",
        server = %server_name,
        role = "server",
        transport = "tls",
        peer = %peer_addr,
        sni = %session.server_name().unwrap_or("-"),
        tls_version = %tls.protocol_version,
        cipher_suite = %tls.cipher_suite,
        kx_group = %tls.kx_group,
        pqc = tls.is_pqc,
        alpn = %tls.alpn,
        handshake = %tls.handshake_kind,
        "TLS handshake negotiated"
    );
}

/// Performs a bounded TLS handshake on `stream`, extracts client X.509 metadata
/// (OIDs, PEM, SAN), constructs a [`ConnectionHandler`] from the latest
/// [`ArcSwap`] service stack, and serves HTTP/1.1 or HTTP/2 traffic.
///
/// # Errors
///
/// Returns [`SrvError::Other`] if the TLS handshake fails or times out after 10 seconds.
pub async fn serve_tls_connection<S>(
    stream: S,
    peer_addr: SocketAddr,
    acceptor: &tokio_rustls::TlsAcceptor,
    dynamic_stack: &Arc<ArcSwap<BoxedCloneService>>,
    oid_mapping: &Arc<HashMap<String, UserRole>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
) -> Result<(), SrvError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let global_base = crate::configuration::Config::try_global()
        .and_then(|c| c.parsed_pki_base_oid.clone());
    serve_tls_connection_with_base_oid(
        stream,
        peer_addr,
        acceptor,
        dynamic_stack,
        oid_mapping,
        cancel_token,
        server_name,
        global_base.as_deref(),
    )
    .await
}

/// Like [`serve_tls_connection`], but uses an explicit `pki_base_oid` slice
/// instead of reading [`Config::try_global`](crate::configuration::Config::try_global).
///
/// # Errors
///
/// Returns [`SrvError::Other`] if the TLS handshake fails or times out after 10 seconds.
#[allow(clippy::too_many_arguments)]
pub async fn serve_tls_connection_with_base_oid<S>(
    stream: S,
    peer_addr: SocketAddr,
    acceptor: &tokio_rustls::TlsAcceptor,
    dynamic_stack: &Arc<ArcSwap<BoxedCloneService>>,
    oid_mapping: &Arc<HashMap<String, UserRole>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    pki_base_oid: Option<&[u64]>,
) -> Result<(), SrvError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_result = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await;

    match tls_result {
        Ok(Ok(tls_stream)) => {
            let (_, session) = tls_stream.get_ref();
            log_server_tls_negotiation(server_name, peer_addr, session);
            let negotiated_sni: Option<Arc<str>> = session.server_name().map(Arc::from);
            let client_meta =
                extract_client_metadata_with_base(session.peer_certificates(), pki_base_oid);

            let handler = ConnectionHandler::with_dynamic_stack(
                dynamic_stack.clone(),
                peer_addr,
                client_meta.oids,
                client_meta.pem,
                client_meta.san,
                oid_mapping.clone(),
            )
            .with_expected_sni(negotiated_sni);

            serve_http_connection(tls_stream, handler, cancel_token).await;
            Ok(())
        }
        Ok(Err(e)) => {
            log_tls_handshake_error(server_name, peer_addr, &e);
            Err(SrvError::Other(format!("TLS handshake failed: {e}")))
        }
        Err(_) => {
            trace!("{}: TLS handshake timed out for {}", server_name, peer_addr);
            Err(SrvError::Other("TLS handshake timed out".to_string()))
        }
    }
}

/// Like [`serve_tls_connection_with_base_oid`], but accepts a live [`ArcSwap`]
/// OID-to-role map so long-lived HTTP/1.1, HTTP/2, and tunneled TLS connections
/// automatically pick up both service-stack and `oid_mapping` updates per request.
///
/// When `tunnel_sni_domain` is `Some`, both the TLS handshake SNI (if present) and
/// every subsequent HTTP `:authority` / `Host` must match the configured tunnel `sni_domain`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_tls_connection_with_dynamic_oids<S>(
    stream: S,
    peer_addr: SocketAddr,
    acceptor: &tokio_rustls::TlsAcceptor,
    dynamic_stack: &Arc<ArcSwap<BoxedCloneService>>,
    oid_mapping: &Arc<ArcSwap<HashMap<String, UserRole>>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    pki_base_oid: Option<&[u64]>,
    tunnel_sni_domain: Option<Arc<str>>,
) -> Result<(), SrvError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_result = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await;

    match tls_result {
        Ok(Ok(tls_stream)) => {
            let (_, session) = tls_stream.get_ref();
            log_server_tls_negotiation(server_name, peer_addr, session);
            let tls_sni = session.server_name();
            let expected_sni = if let Some(tunnel_sni) = tunnel_sni_domain {
                if let Some(actual_sni) = tls_sni
                    && !crate::normalize_sni_host(actual_sni)
                        .eq_ignore_ascii_case(crate::normalize_sni_host(&tunnel_sni))
                {
                    warn!(
                        "{}: Tunneled TLS SNI '{}' does not match configured tunnel sni_domain '{}' from {}",
                        server_name, actual_sni, tunnel_sni, peer_addr
                    );
                    return Err(SrvError::Other(format!(
                        "TLS SNI '{actual_sni}' does not match tunnel sni_domain '{tunnel_sni}'"
                    )));
                }
                Some(tunnel_sni)
            } else {
                tls_sni.map(Arc::<str>::from)
            };

            let client_meta =
                extract_client_metadata_with_base(session.peer_certificates(), pki_base_oid);

            let handler = ConnectionHandler::with_dynamic_stack_and_oids(
                dynamic_stack.clone(),
                peer_addr,
                client_meta.oids,
                client_meta.pem,
                client_meta.san,
                oid_mapping.clone(),
            )
            .with_expected_sni(expected_sni);

            serve_http_connection(tls_stream, handler, cancel_token).await;
            Ok(())
        }
        Ok(Err(e)) => {
            log_tls_handshake_error(server_name, peer_addr, &e);
            Err(SrvError::Other(format!("TLS handshake failed: {e}")))
        }
        Err(_) => {
            trace!("{}: TLS handshake timed out for {}", server_name, peer_addr);
            Err(SrvError::Other("TLS handshake timed out".to_string()))
        }
    }
}

/// Runs the Praeco side of a Relay Server tunnel over an already-established
/// control-plane stream (e.g., an outbound mTLS stream to the Relay Control Plane),
/// using [`CONNECTION_DRAIN_TIMEOUT`](crate::runner::CONNECTION_DRAIN_TIMEOUT) for
/// graceful connection draining.
///
/// Performs:
/// 1. SNI registration (`REGISTER <sni_domain> [PROXY_V2]\n`).
/// 2. Yamux client multiplexer initialization with scaled receive windows.
/// 3. Inbound stream accept loop with [`ConnectionTracker`] enforcement,
///    fail-closed PROXY v2 resolution ([`resolve_tunnel_peer`]), end-to-end
///    TLS termination, and HTTP/1.1 + HTTP/2 serving ([`serve_tls_connection`]).
///
/// # Errors
///
/// Returns [`SrvError::Other`] if writing the registration command fails.
#[cfg(feature = "relay")]
#[allow(clippy::too_many_arguments)]
pub async fn run_tunnel_over_stream<S>(
    control_stream: S,
    tunnel: &TunnelConfig,
    tls_config: Arc<RustlsServerConfig>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    connection_tracker: Arc<ConnectionTracker>,
) -> Result<(), SrvError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_tunnel_over_stream_with_drain_timeout(
        control_stream,
        tunnel,
        tls_config,
        dynamic_stack,
        cancel_token,
        server_name,
        oid_mapping,
        connection_tracker,
        crate::runner::CONNECTION_DRAIN_TIMEOUT,
    )
    .await
}

/// Like [`run_tunnel_over_stream`], but uses a caller-supplied `drain_timeout` when
/// waiting for in-flight tunneled connections to finish on shutdown.
#[cfg(feature = "relay")]
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all, fields(server = %server_name, sni = %tunnel.sni_domain), err)]
pub async fn run_tunnel_over_stream_with_drain_timeout<S>(
    control_stream: S,
    tunnel: &TunnelConfig,
    tls_config: Arc<RustlsServerConfig>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
) -> Result<(), SrvError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let global_base: Option<Arc<[u64]>> = crate::configuration::Config::try_global()
        .and_then(|c| c.parsed_pki_base_oid.as_deref().map(Arc::from));
    run_tunnel_over_stream_with_drain_timeout_and_base_oid(
        control_stream,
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

/// Like [`run_tunnel_over_stream_with_drain_timeout`], but accepts an explicit
/// `pki_base_oid` instead of reading [`Config::try_global`](crate::configuration::Config::try_global).
#[cfg(feature = "relay")]
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all, fields(server = %server_name, sni = %tunnel.sni_domain), err)]
pub async fn run_tunnel_over_stream_with_drain_timeout_and_base_oid<S>(
    control_stream: S,
    tunnel: &TunnelConfig,
    tls_config: Arc<RustlsServerConfig>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    oid_mapping: Arc<HashMap<String, UserRole>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
    pki_base_oid: Option<Arc<[u64]>>,
) -> Result<(), SrvError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let live_acceptor = Arc::new(ArcSwap::from_pointee(tokio_rustls::TlsAcceptor::from(
        tls_config,
    )));
    let live_oid_mapping = Arc::new(ArcSwap::new(oid_mapping));
    let live_pki_base_oid = Arc::new(ArcSwap::from_pointee(pki_base_oid));
    run_tunnel_over_stream_dynamic(
        control_stream,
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

/// Internal reload-aware tunnel loop using live [`ArcSwap`] handles for the TLS acceptor,
/// OID role table, and PKI base OID so `SIGHUP` updates apply to new streams on an existing
/// Yamux tunnel without dropping the control connection.
#[cfg(feature = "relay")]
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all, fields(server = %server_name, sni = %tunnel.sni_domain), err)]
pub(crate) async fn run_tunnel_over_stream_dynamic<S>(
    mut control_stream: S,
    tunnel: &TunnelConfig,
    live_acceptor: Arc<ArcSwap<tokio_rustls::TlsAcceptor>>,
    dynamic_stack: Arc<ArcSwap<BoxedCloneService>>,
    cancel_token: CancellationToken,
    server_name: &'static str,
    live_oid_mapping: Arc<ArcSwap<HashMap<String, UserRole>>>,
    connection_tracker: Arc<ConnectionTracker>,
    drain_timeout: Duration,
    live_pki_base_oid: Arc<ArcSwap<Option<Arc<[u64]>>>>,
) -> Result<(), SrvError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // 1. Register SNI with capability negotiation (Phase 4)
    let reg_cmd = if tunnel.proxy_protocol {
        format!("REGISTER {} PROXY_V2\n", tunnel.sni_domain)
    } else {
        format!("REGISTER {}\n", tunnel.sni_domain)
    };
    control_stream
        .write_all(reg_cmd.as_bytes())
        .await
        .map_err(|e| SrvError::Other(format!("Failed to write REGISTER command: {e}")))?;
    control_stream
        .flush()
        .await
        .map_err(|e| SrvError::Other(format!("Failed to flush REGISTER command: {e}")))?;

    // 2. Setup Yamux (S-27: configurable concurrent streams + bounded receive window)
    let max_streams = tunnel.max_yamux_streams.unwrap_or(4096).max(1);
    let mut cfg = yamux::Config::default();
    cfg.set_max_connection_receive_window(None);
    cfg.set_max_num_streams(max_streams);
    let bounded_window = max_streams
        .saturating_mul(256 * 1024)
        .max(4 * 1024 * 1024);
    cfg.set_max_connection_receive_window(Some(bounded_window));
    let mut connection = yamux::Connection::new(control_stream.compat(), cfg, yamux::Mode::Client);

    info!(
        "{}: Tunnel connected successfully to {}",
        server_name, tunnel.target_url
    );

    let use_proxy_protocol = tunnel.proxy_protocol;
    let sni_domain = tunnel.sni_domain.clone();
    let expected_tunnel_sni: Arc<str> = Arc::from(tunnel.sni_domain.as_str());
    let stream_token = cancel_token.child_token();
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    // 3. Accept Streams loop
    loop {
        tokio::select! {
            _ = cancel_token.cancelled() => break,
            Some(res) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                if let Err(e) = res {
                    if e.is_panic() {
                        error!("{}: Tunneled connection task panicked: {:?}", server_name, e);
                    } else if !e.is_cancelled() {
                        error!("{}: Tunneled connection task failed: {:?}", server_name, e);
                    }
                }
            }
            inbound = std::future::poll_fn(|cx| connection.poll_next_inbound(cx)) => {
                match inbound {
                    Some(Ok(yamux_stream)) => {
                        trace!("{}: Tunneled connection accepted", server_name);
                        let connection_guard = match connection_tracker.acquire(None) {
                            Ok(guard) => guard,
                            Err(AcquireError::GlobalLimitReached { current, max }) => {
                                warn!("{}: Tunneled connection rejected: global connection limit reached ({} >= {})", server_name, current, max);
                                continue;
                            }
                            Err(AcquireError::IpLimitReached { ip, current, max }) => {
                                warn!("{}: Tunneled connection rejected: IP connection limit reached for {} ({} >= {})", server_name, ip, current, max);
                                continue;
                            }
                            Err(e) => {
                                warn!("{}: Tunneled connection rejected: {}", server_name, e);
                                continue;
                            }
                        };
                        let acceptor = (**live_acceptor.load()).clone();
                        let dynamic_stack = dynamic_stack.clone();
                        let oid_mapping = live_oid_mapping.clone();
                        let conn_token = stream_token.clone();
                        let span_sni = sni_domain.clone();
                        let expected_tunnel_sni = expected_tunnel_sni.clone();
                        let pki_base_oid = (**live_pki_base_oid.load()).clone();

                        conn_tasks.spawn(async move {
                            let mut connection_guard = connection_guard;
                            let compat_stream = yamux_stream.compat();

                            // Fail-closed: with `proxy_protocol = true` a stream without a
                            // valid PROXY v2 header is dropped instead of being attributed
                            // to the unspecified address (which would bypass per-IP limits).
                            let Some((peer_addr, stream)) = resolve_tunnel_peer(
                                compat_stream,
                                use_proxy_protocol,
                                server_name,
                            )
                            .await
                            else {
                                return;
                            };

                            // Enforce per-IP concurrency limits now that real client IP is resolved
                            if !peer_addr.ip().is_unspecified()
                                && let Err(e) = connection_guard.bind_ip(peer_addr.ip())
                            {
                                warn!("{}: Tunneled connection rejected: {}", server_name, e);
                                return;
                            }

                            let _ = serve_tls_connection_with_dynamic_oids(
                                stream,
                                peer_addr,
                                &acceptor,
                                &dynamic_stack,
                                &oid_mapping,
                                conn_token,
                                server_name,
                                pki_base_oid.as_deref(),
                                Some(expected_tunnel_sni),
                            )
                            .await;
                        }.instrument(tracing::info_span!("tunneled_connection", server = %server_name, sni = %span_sni)));
                    }
                    Some(Err(e)) => {
                        error!("{}: Tunnel error: {:?}", server_name, e);
                        break;
                    }
                    None => {
                        info!("{}: Tunnel closed by Relay", server_name);
                        break;
                    }
                }
            }
        }
    }

    if cancel_token.is_cancelled() {
        // Keep polling `connection` during drain because active Yamux streams need the
        // multiplexer driver to exchange frames and complete HTTP/2 GOAWAY shutdowns.
        if !conn_tasks.is_empty() {
            let drain = async {
                while !conn_tasks.is_empty() {
                    tokio::select! {
                        Some(res) = conn_tasks.join_next() => {
                            if let Err(e) = res {
                                if e.is_panic() {
                                    error!("{}: Tunneled connection task panicked during drain: {:?}", server_name, e);
                                } else if !e.is_cancelled() {
                                    error!("{}: Tunneled connection task failed during drain: {:?}", server_name, e);
                                }
                            }
                        }
                        inbound = std::future::poll_fn(|cx| connection.poll_next_inbound(cx)) => {
                            match inbound {
                                Some(Ok(extra_stream)) => drop(extra_stream),
                                Some(Err(_)) | None => break,
                            }
                        }
                    }
                }
            };
            if tokio::time::timeout(drain_timeout, drain).await.is_err() {
                warn!(
                    "{}: Tunnel connection drain timed out after {:?}; aborting {} remaining task(s)",
                    server_name,
                    drain_timeout,
                    conn_tasks.len()
                );
                conn_tasks.abort_all();
                while let Some(res) = conn_tasks.join_next().await {
                    if let Err(e) = res && e.is_panic() {
                        error!("{}: Tunneled connection task panicked during abort: {:?}", server_name, e);
                    }
                }
            }
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| connection.poll_close(cx)),
        )
        .await;
    } else {
        // Underlying Yamux connection closed or errored: cancel active stream handlers and reap.
        stream_token.cancel();
        let drain = async {
            while let Some(res) = conn_tasks.join_next().await {
                if let Err(e) = res && e.is_panic() {
                    error!("{}: Tunneled connection task panicked: {:?}", server_name, e);
                }
            }
        };
        if tokio::time::timeout(Duration::from_secs(2), drain).await.is_err() {
            conn_tasks.abort_all();
            while let Some(res) = conn_tasks.join_next().await {
                if let Err(e) = res && e.is_panic() {
                    error!("{}: Tunneled connection task panicked during abort: {:?}", server_name, e);
                }
            }
        }
    }

    Ok(())
}

/// Returns `true` only if `MiddlewareLayer::PathSanitizer` appears before any
/// path-consuming security middleware (such as `IpFilter`, `RateLimiter`, `JwtAuth`,
/// or `Inspection`). If placed later, `build_service_stack_with_base` prepends an
/// outer `PathSanitizerLayer` so security checks always inspect canonicalized URIs.
fn sanitizer_precedes_security_layers(layers: &[MiddlewareLayer]) -> bool {
    for layer in layers {
        match layer {
            MiddlewareLayer::PathSanitizer => return true,
            MiddlewareLayer::Logger
            | MiddlewareLayer::SecurityHeaders(_)
            | MiddlewareLayer::TraceId
            | MiddlewareLayer::Timing
            | MiddlewareLayer::Counter
            | MiddlewareLayer::AltSvc
            | MiddlewareLayer::Cors(_) => continue,
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tunnel_peer_tests {
    use super::resolve_tunnel_peer;
    use std::io::Cursor;
    use std::net::SocketAddr;

    #[tokio::test]
    async fn test_without_proxy_protocol_peer_is_unspecified() {
        let (addr, _stream) = resolve_tunnel_peer(Cursor::new(vec![0x16, 0x03, 0x01]), false, "t")
            .await
            .expect("stream without proxy_protocol must be accepted");
        assert!(addr.ip().is_unspecified());
    }

    #[tokio::test]
    async fn test_valid_proxy_v2_ipv4_header_yields_real_client_addr() {
        let src: SocketAddr = "203.0.113.7:54321".parse().unwrap();
        let dst: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let mut bytes = common::proxy_protocol::encode_proxy_v2(src, dst);
        bytes.extend_from_slice(b"\x16\x03\x01tls-client-hello");

        let (addr, _stream) = resolve_tunnel_peer(Cursor::new(bytes), true, "t")
            .await
            .expect("valid PROXY v2 header must be accepted");
        assert_eq!(addr, src);
    }

    #[tokio::test]
    async fn test_valid_proxy_v2_ipv6_header_yields_real_client_addr() {
        let src: SocketAddr = "[2001:db8::1]:40000".parse().unwrap();
        let dst: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let bytes = common::proxy_protocol::encode_proxy_v2(src, dst);

        let (addr, _stream) = resolve_tunnel_peer(Cursor::new(bytes), true, "t")
            .await
            .expect("valid IPv6 PROXY v2 header must be accepted");
        assert_eq!(addr, src);
    }

    /// [F-04] A raw TLS ClientHello (no PROXY header) must be rejected fail-closed
    /// when `proxy_protocol = true`, never attributed to `0.0.0.0:0`.
    #[tokio::test]
    async fn test_missing_proxy_header_is_rejected_fail_closed() {
        let tls_client_hello = vec![
            0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03, 0xde, 0xad, 0xbe,
            0xef, 0x00, 0x11, 0x22, 0x33, 0x44,
        ];
        assert!(
            resolve_tunnel_peer(Cursor::new(tls_client_hello), true, "t")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_truncated_proxy_header_is_rejected() {
        // Fewer than the 16 bytes of a PROXY v2 fixed header, then EOF.
        assert!(
            resolve_tunnel_peer(Cursor::new(vec![0x0d, 0x0a, 0x0d, 0x0a]), true, "t")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_empty_stream_is_rejected_when_proxy_protocol_required() {
        assert!(
            resolve_tunnel_peer(Cursor::new(Vec::<u8>::new()), true, "t")
                .await
                .is_none()
        );
    }

    #[test]
    fn test_sanitizer_precedence_helper_enforces_outer_positioning() {
        use super::{MiddlewareLayer, sanitizer_precedes_security_layers};
        assert!(sanitizer_precedes_security_layers(&[
            MiddlewareLayer::Logger,
            MiddlewareLayer::TraceId,
            MiddlewareLayer::PathSanitizer,
            MiddlewareLayer::Inspection,
        ]));
        assert!(!sanitizer_precedes_security_layers(&[
            MiddlewareLayer::Logger,
            MiddlewareLayer::Inspection,
            MiddlewareLayer::PathSanitizer,
        ]));
        assert!(!sanitizer_precedes_security_layers(&[
            MiddlewareLayer::Logger,
            MiddlewareLayer::JwtAuth(crate::configuration::JwtAuthConfig {
                jwt_public_keys: vec!["k.pem".to_string()],
                cookie_fallback: None,
                redirect_on_failure: None,
                expected_issuer: "iss".to_string(),
                expected_audience: "aud".to_string(),
                revoke_on_paths: vec![],
                require_jti: true,
                max_token_lifetime_seconds: common::DEFAULT_MAX_JWT_LIFETIME_SECS,
                optional: false,
            }),
            MiddlewareLayer::PathSanitizer,
        ]));
    }

    #[tokio::test]
    async fn test_build_service_stack_restricts_grpc_stream_policy_on_non_grpc_servers()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{GrpcStreamPolicy, build_service_stack, derive_grpc_stream_policy};
        use crate::{SrvError, configuration::Config};
        use bytes::Bytes;
        use http_body_util::BodyExt;
        use std::sync::Arc;
        use tower::ServiceExt;

        let echo_toml = r#"
            [[Server]]
            name = "EchoMaxPayloadPolicyTest"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Echo"
            authentication = "None"

            [Server.Layers]
            enabled = ["MaxPayload"]

            [Server.Layers.MaxPayload]
            max_bytes = 25
        "#;
        let mut echo_cfg: Config = toml::from_str(echo_toml)?;
        echo_cfg.servers[0].finalize()?;
        let echo_srv = Arc::new(echo_cfg.servers.remove(0));
        assert_eq!(derive_grpc_stream_policy(&echo_srv), GrpcStreamPolicy::Disabled);

        let echo_stack = build_service_stack(&echo_srv)?;
        let mut disguised_body = Vec::new();
        for b in *b"AB" {
            disguised_body.push(0x00);
            disguised_body.extend_from_slice(&(15u32).to_be_bytes());
            disguised_body.extend_from_slice(&[b; 15]);
        }

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<http_body::Frame<Bytes>, SrvError>>(2);
        struct ChanBody {
            rx: tokio::sync::mpsc::Receiver<Result<http_body::Frame<Bytes>, SrvError>>,
        }
        impl http_body::Body for ChanBody {
            type Data = Bytes;
            type Error = SrvError;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
                self.rx.poll_recv(cx)
            }
        }
        tx.send(Ok(http_body::Frame::data(Bytes::from(disguised_body))))
            .await?;
        drop(tx);

        let req = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri("/")
            .header(hyper::header::CONTENT_TYPE, "application/grpc")
            .body(ChanBody { rx }.boxed())?;
        let resp = echo_stack.oneshot(req).await?;
        assert_eq!(resp.status(), hyper::StatusCode::PAYLOAD_TOO_LARGE);

        let router_toml = r#"
            [[Server]]
            name = "RouterMixedGrpcPolicyTest"
            ip = "127.0.0.1"
            port = 8081
            protocol = "http"
            service = "Router"
            authentication = "None"

            [Server.Layers]
            enabled = []

            [Server.ReverseRoutes."/api"]
            upstreams = ["http://127.0.0.1:9001"]
            backend_type = "rest"

            [Server.ReverseRoutes."/chat.ChatService"]
            upstreams = ["http://127.0.0.1:9002"]
            backend_type = "grpc_passthrough"
        "#;
        let mut router_cfg: Config = toml::from_str(router_toml)?;
        router_cfg.servers[0].finalize()?;
        assert_eq!(
            derive_grpc_stream_policy(&router_cfg.servers[0]),
            GrpcStreamPolicy::AllowPrefixes(Arc::from(["/chat.ChatService".to_string()]))
        );

        Ok(())
    }

    #[test]
    fn test_is_benign_tls_handshake_disconnect_classification() {
        for kind in [
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
        ] {
            let err = std::io::Error::new(kind, "peer closed during handshake");
            assert!(
                super::is_benign_tls_handshake_disconnect(&err),
                "expected {:?} to be classified as benign disconnect",
                kind
            );
        }

        for kind in [
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Other,
        ] {
            let err = std::io::Error::new(kind, "tls protocol or cert failure");
            assert!(
                !super::is_benign_tls_handshake_disconnect(&err),
                "expected {:?} not to be classified as benign disconnect",
                kind
            );
        }
    }
}
