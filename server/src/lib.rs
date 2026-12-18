#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! # Server Library Crate Root
//!
//! This module defines the **core types** and the [`ConnectionHandler`] that
//! together form the backbone of the reverse-proxy server.
//!
//! ## Contents
//!
//! | Item | Purpose |
//! |------|---------|
//! | [`SrvBody`] / [`ServiceRespBody`] | Unified, boxed HTTP body type used throughout the service stack. |
//! | [`BoxedCloneService`] | A type-erased, cloneable Tower service – the fully assembled middleware pipeline. |
//! | [`H3Body`] | Adapter that bridges an HTTP/3 (QUIC) receive stream into a [`http_body::Body`]. |
//! | [`ConnectionHandler`] | Per-connection glue: injects client metadata (IP, roles) and security headers. |
//!
//! ## Module re-exports
//!
//! The crate publicly exposes its core building blocks:
//! - [`configuration`] – TOML-driven server configuration and route parsing.
//! - [`connection_tracker`] – Global and per-IP connection limits.
//! - [`error`] – The unified [`SrvError`] error type.
//! - [`middleware`] – Tower layers (logging, Alt-Svc, JWT, routing, …).
//! - [`registry`] – Named in-process service registry (`ServiceRegistry`) for hybrid `Config.toml` + Rust handlers.
//! - [`runner`] – Transport listeners (HTTP/1.1, H2, H3/QUIC), health checks, and tunnel client.
//! - [`stack`] – Service stack assembly, TLS configuration builders, and stream runners.
//! - [`tls_conf`] – TLS acceptor construction for `rustls`.
//! - [`web`] *(feature `web`)* – Composable HTTP router, typed extractors, and WAF rule sync.

use bytes::Buf;
use core::net::SocketAddr;
use futures::Stream;
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
};
// use pin_project::pin_project;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tower::Service;

// ── Public Modules ───────────────────────────────────────────────────────────

/// Server configuration, route parsing, and role definitions.
pub mod configuration;
/// Connection tracking and limits (global and per-IP).
pub mod connection_tracker;
/// Unified error type ([`SrvError`]) used across all layers.
pub mod error;
/// Tower middleware layers (logging, Alt-Svc header injection, routing, …).
pub mod middleware;
/// Named in-process service registry for hybrid `Config.toml` + embedded Rust handlers.
pub mod registry;
/// Transport listeners, active upstream health checks, and outbound relay tunnel runner.
pub mod runner;
/// Service stack assembly, TLS configuration builders, and stream runners.
pub mod stack;
/// TLS acceptor and `rustls` configuration helpers.
pub mod tls_conf;
/// Composable HTTP endpoint router and typed extractors (enabled via the `web` feature).
#[cfg(feature = "web")]
pub mod web;
pub use common::Claims;
pub use error::SrvError;
pub use registry::{RegisteredService, ServiceRegistry, ServiceRegistryError};
pub use middleware::{
    CacheBypass, CacheLayer, CachedResponse, FlightAborted, SharedResponseCache, Singleflight,
    configure_global_response_cache, global_response_cache,
};
#[cfg(feature = "cache-l2-dragonfly")]
pub use middleware::{
    reconcile_global_l2_cache, shutdown_global_l2_cache, validate_l2_cache_reload,
};
pub use runner::{
    CONNECTION_DRAIN_TIMEOUT, DualStackHandles, ServerReloadUpdate, run_dual_stack, run_servers,
    run_servers_with_registry, run_tunnel, run_tunnel_with_timeout,
    run_tunnel_with_timeout_and_base_oid, run_with_config_and_registry,
    run_with_config_registry_and_signals, spawn_dual_stack, spawn_router_health_checks,
    spawn_router_health_checks_in, start_single_server, start_single_server_reloadable,
    start_single_server_with_socket_signal,
};
#[cfg(feature = "cli")]
pub use runner::{run_cli_with_registry, setup_tracing};
pub use stack::{
    apply_layers, build_rustls_config, build_service_stack, build_service_stack_with_base,
    build_service_stack_with_registry, build_tunnel_tls_connector, resolve_tunnel_peer,
    run_tunnel_over_stream, run_tunnel_over_stream_with_drain_timeout,
    run_tunnel_over_stream_with_drain_timeout_and_base_oid, serve_http_connection,
    serve_tls_connection, serve_tls_connection_with_base_oid, wrap_serve_dir, wrap_tonic_routes,
};
#[cfg(feature = "cache-l2-dragonfly")]
pub use stack::{
    build_service_stack_with_base_and_cache, build_service_stack_with_cache,
    build_service_stack_with_registry_and_cache,
};

// ── Type Aliases ─────────────────────────────────────────────────────────────

/// The canonical body type flowing through the Tower service stack.
///
/// A boxed, dynamically-dispatched HTTP body whose data chunks are [`Bytes`]
/// and whose error type is [`SrvError`]. Using a single body type across all
/// middleware avoids generic-parameter explosion.
pub type SrvBody = BoxBody<Bytes, SrvError>;

/// Alias for response bodies – identical to [`SrvBody`] for symmetry.
///
/// Having a separate alias makes it easy to diverge later (e.g. if response
/// bodies need different constraints) without touching every signature.
pub type ServiceRespBody = SrvBody;

/// Constructs an HTTP [`Response`] infallibly without falling back to `Response::builder().unwrap()`.
pub(crate) fn build_infallible_response<B>(
    status: hyper::StatusCode,
    content_type: Option<hyper::header::HeaderValue>,
    body: B,
) -> Response<B> {
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    if let Some(ct) = content_type {
        resp.headers_mut().insert(hyper::header::CONTENT_TYPE, ct);
    }
    resp
}

/// Consumes a pre-built short-circuit response from a middleware `Future`, returning
/// a `500 Internal Server Error` fallback instead of panicking if polled after completion.
pub(crate) fn poll_ready_response<E>(
    slot: &mut Option<Response<ServiceRespBody>>,
) -> Poll<Result<Response<ServiceRespBody>, E>> {
    let resp = slot.take().unwrap_or_else(|| {
        let body = http_body_util::Full::new(Bytes::from_static(b"Internal Server Error"))
            .map_err(SrvError::from)
            .boxed();
        build_infallible_response(hyper::StatusCode::INTERNAL_SERVER_ERROR, None, body)
    });
    Poll::Ready(Ok(resp))
}

pub trait CloneSyncService<R, U, E>: Send + Sync {
    fn clone_box(&self) -> Box<dyn CloneSyncService<R, U, E>>;
    fn poll_ready_box(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), E>>;
    fn call_box(&mut self, request: R) -> Pin<Box<dyn Future<Output = Result<U, E>> + Send>>;
}

impl<R, U, E, S> CloneSyncService<R, U, E> for S
where
    S: Service<R, Response = U, Error = E> + Clone + Send + Sync + 'static,
    S::Future: Send + 'static,
{
    fn clone_box(&self) -> Box<dyn CloneSyncService<R, U, E>> {
        Box::new(self.clone())
    }

    fn poll_ready_box(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), E>> {
        self.poll_ready(cx)
    }

    fn call_box(&mut self, request: R) -> Pin<Box<dyn Future<Output = Result<U, E>> + Send>> {
        Box::pin(self.call(request))
    }
}

pub struct BoxCloneSyncService<T, U, E>(Box<dyn CloneSyncService<T, U, E>>);

impl<T, U, E> BoxCloneSyncService<T, U, E> {
    pub fn new<S>(inner: S) -> Self
    where
        S: Service<T, Response = U, Error = E> + Clone + Send + Sync + 'static,
        S::Future: Send + 'static,
    {
        BoxCloneSyncService(Box::new(inner))
    }
}

impl<T, U, E> Clone for BoxCloneSyncService<T, U, E> {
    fn clone(&self) -> Self {
        BoxCloneSyncService(self.0.clone_box())
    }
}

impl<T, U, E> Service<T> for BoxCloneSyncService<T, U, E> {
    type Response = U;
    type Error = E;
    type Future = Pin<Box<dyn Future<Output = Result<U, E>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), E>> {
        self.0.poll_ready_box(cx)
    }

    fn call(&mut self, request: T) -> Self::Future {
        self.0.call_box(request)
    }
}

pub trait BoxCloneSyncServiceExt<T>: Service<T> {
    fn boxed_clone_sync(self) -> BoxCloneSyncService<T, Self::Response, Self::Error>
    where
        Self: Sized + Clone + Send + Sync + 'static,
        Self::Future: Send + 'static;
}

impl<R, S: Service<R>> BoxCloneSyncServiceExt<R> for S {
    fn boxed_clone_sync(self) -> BoxCloneSyncService<R, Self::Response, Self::Error>
    where
        Self: Sized + Clone + Send + Sync + 'static,
        Self::Future: Send + 'static,
    {
        BoxCloneSyncService::new(self)
    }
}

/// A fully assembled, type-erased, **cloneable** Tower service.
///
/// This is the end product of stacking all middleware layers. It accepts a
/// `Request<SrvBody>` and produces a `Response<ServiceRespBody>`. Because it
/// is clone-able, it can be shared across connections via cheap `Arc`-based
/// cloning internally.
pub type BoxedCloneService = BoxCloneSyncService<Request<SrvBody>, Response<ServiceRespBody>, SrvError>;

// ── HTTP/3 Body Adapter ──────────────────────────────────────────────────────

/// The concrete receive-stream type from the `h3` + `h3_quinn` stack.
///
/// We use `RecvStream` (not `BidiStream`) because the request/response
/// halves are split: the server reads from `RecvStream` and writes to a
/// separate `SendStream`.
type H3RecvStream = h3::server::RequestStream<h3_quinn::RecvStream, bytes::Bytes>;

/// Adapter that presents an HTTP/3 QUIC receive stream as an [`http_body::Body`].
///
/// Hyper's service stack expects bodies to implement [`http_body::Body`], but
/// the `h3` crate exposes data through an async [`Stream`]. `H3Body` bridges
/// the two by wrapping the stream in a pinned, heap-allocated box and
/// delegating [`Body::poll_frame`] to [`Stream::poll_next`].
///
/// # Construction
///
/// Created via [`H3Body::new`], which takes ownership of an [`H3RecvStream`]
/// and internally builds a [`futures::stream::unfold`] that repeatedly calls
/// [`recv_data()`](h3::server::RequestStream::recv_data) until EOF or error.
pub struct H3Body {
    /// The underlying async stream of body frames, type-erased and pinned.
    ///
    /// Each item is a `Result<Frame<Bytes>, SrvError>`. The stream yields
    /// `None` on EOF and `Some(Err(…))` on transport errors.
    inner: Pin<Box<dyn Stream<Item = Result<http_body::Frame<Bytes>, SrvError>> + Send + Sync>>,
}

/// Default per-frame idle timeout enforced while reading an in-flight HTTP request body.
pub(crate) const DEFAULT_BODY_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Wraps an inbound HTTP/1.1 or HTTP/2 request body to abort stalled/Slowloris uploads
/// if no body frame arrives within [`Self::timeout`] while the body is actively polled.
///
/// Connections sitting idle between keep-alive requests are unaffected because the timer
/// only runs while awaiting a pending frame from the request body stream.
#[pin_project::pin_project]
pub(crate) struct IdleTimeoutBody<B> {
    #[pin]
    inner: B,
    #[pin]
    sleep: tokio::time::Sleep,
    deadline_armed: bool,
    timed_out: bool,
    timeout: Duration,
}

impl<B> IdleTimeoutBody<B> {
    pub(crate) fn new(inner: B, timeout: Duration) -> Self {
        Self {
            inner,
            sleep: tokio::time::sleep(timeout),
            deadline_armed: false,
            timed_out: false,
            timeout,
        }
    }
}

impl<B> http_body::Body for IdleTimeoutBody<B>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<SrvError>,
{
    type Data = Bytes;
    type Error = SrvError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.timed_out {
            return Poll::Ready(None);
        }

        match this.inner.poll_frame(cx) {
            Poll::Ready(res) => {
                *this.deadline_armed = false;
                Poll::Ready(res.map(|r| r.map_err(Into::into)))
            }
            Poll::Pending => {
                if !*this.deadline_armed {
                    this.sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + *this.timeout);
                    *this.deadline_armed = true;
                }
                match this.sleep.poll(cx) {
                    Poll::Ready(()) => {
                        *this.timed_out = true;
                        Poll::Ready(Some(Err(SrvError::ClientAborted(format!(
                            "Request body idle timeout after {:?}",
                            *this.timeout
                        )))))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl H3Body {
    /// Creates a new `H3Body` by converting an HTTP/3 receive stream into
    /// an async [`Stream`] of body frames with a 30-second per-frame idle timeout.
    pub fn new(stream: H3RecvStream) -> Self {
        Self::with_timeout(stream, DEFAULT_BODY_FRAME_TIMEOUT)
    }

    /// Creates a new `H3Body` with an explicit per-frame receive idle timeout.
    pub fn with_timeout(stream: H3RecvStream, timeout: Duration) -> Self {
        let s = futures::stream::unfold((stream, false), move |(mut s, finished)| async move {
            if finished {
                return None;
            }
            match tokio::time::timeout(timeout, s.recv_data()).await {
                Ok(Ok(Some(mut bytes))) => {
                    let frame = http_body::Frame::data(bytes.copy_to_bytes(bytes.remaining()));
                    Some((Ok(frame), (s, false)))
                }
                Ok(Ok(None)) => None, // EOF
                Ok(Err(e)) => Some((Err(SrvError::from(e.to_string())), (s, true))),
                Err(_) => Some((
                    Err(SrvError::ClientAborted(format!(
                        "HTTP/3 request body idle timeout after {:?}",
                        timeout
                    ))),
                    (s, true),
                )),
            }
        });

        Self { inner: Box::pin(s) }
    }
}

/// [`http_body::Body`] implementation for [`H3Body`].
///
/// Delegates frame polling directly to the inner async stream. Because the
/// stream already yields `Result<Frame<Bytes>, SrvError>`, no additional
/// transformation is needed — this is a thin forwarding impl.
impl http_body::Body for H3Body {
    type Data = Bytes;
    type Error = SrvError;

    /// Polls the underlying QUIC receive stream for the next body frame.
    ///
    /// Returns:
    /// - `Poll::Ready(Some(Ok(frame)))` – a data frame is available.
    /// - `Poll::Ready(Some(Err(e)))` – a transport error occurred.
    /// - `Poll::Ready(None)` – the body has been fully received (EOF).
    /// - `Poll::Pending` – no data available yet; the waker is registered.
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.inner.as_mut().poll_next(cx)
    }
}

// Optimization 5
// ── Pre-Computed Security Headers ────────────────────────────────────────────
//
// Using `HeaderValue::from_static` avoids ANY allocations or atomic operations
// (like Arc cloning) on the hot path. It is entirely zero-cost.

use hyper::header::HeaderValue;

const CACHE_CTL_VALUE: HeaderValue = HeaderValue::from_static("no-store");

// ── Connection Handler ───────────────────────────────────────────────────────

use crate::configuration::UserRole;
use std::sync::Arc;

/// Per-connection bridge between the network transport and the application's
/// Tower service stack.
///
/// A `ConnectionHandler` is created once per accepted TLS connection and is
/// then cloned for every HTTP request that arrives on that connection (HTTP/2
/// multiplexes many requests over a single connection).
///
/// # Responsibilities
///
/// 1. **Client metadata injection** – Stores the peer's [`SocketAddr`] and
///    resolved [`UserRole`]s, and attaches them as request extensions so
///    downstream middleware (e.g. the router's RBAC check) can access them.
/// 2. **Security header enforcement** – Appends a set of hardened HTTP
///    response headers (HSTS, CSP, etc.) to **every** response, regardless
///    of what the upstream backend or middleware returns.
/// 3. **Body type bridging** – Converts Hyper's native [`Incoming`] body
///    into the unified [`SrvBody`] type expected by the service stack.
///
/// # Cloning
///
/// `ConnectionHandler` is cheaply cloneable: the inner service uses
/// [`BoxCloneService`] (internally `Arc`-based) and the role list is
/// wrapped in an [`Arc`].
/// Verified client certificate PEM stored behind a shared `Arc<str>` so per-request
/// extension injection clones only a reference count rather than the full certificate text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PemCertExtension(pub Arc<str>);

impl From<String> for PemCertExtension {
    fn from(value: String) -> Self {
        Self(Arc::from(value))
    }
}

impl From<&str> for PemCertExtension {
    fn from(value: &str) -> Self {
        Self(Arc::from(value))
    }
}

impl From<Arc<str>> for PemCertExtension {
    fn from(value: Arc<str>) -> Self {
        Self(value)
    }
}

impl std::ops::Deref for PemCertExtension {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for PemCertExtension {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Verified client certificate SAN stored behind a shared `Arc<str>` to avoid
/// per-request heap allocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanCertExtension(pub Arc<str>);

impl From<String> for SanCertExtension {
    fn from(value: String) -> Self {
        Self(Arc::from(value))
    }
}

impl From<&str> for SanCertExtension {
    fn from(value: &str) -> Self {
        Self(Arc::from(value))
    }
}

impl From<Arc<str>> for SanCertExtension {
    fn from(value: Arc<str>) -> Self {
        Self(value)
    }
}

impl std::ops::Deref for SanCertExtension {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SanCertExtension {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Raw OID suffix strings extracted from the client certificate, stored behind an `Arc`
/// so per-request extension injection is zero-copy.
/// Preserved so that the IdP service can embed them in issued JWTs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidCertExtension(pub Arc<Vec<String>>);

impl From<Vec<String>> for OidCertExtension {
    fn from(value: Vec<String>) -> Self {
        Self(Arc::new(value))
    }
}

impl From<Arc<Vec<String>>> for OidCertExtension {
    fn from(value: Arc<Vec<String>>) -> Self {
        Self(value)
    }
}

impl std::ops::Deref for OidCertExtension {
    type Target = [String];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[String]> for OidCertExtension {
    fn as_ref(&self) -> &[String] {
        &self.0
    }
}

/// Pre-encoded URL-escaped PEM client certificate [`hyper::header::HeaderValue`] cached once
/// per mTLS connection so [`crate::middleware::router::headers::prepare_proxy_headers`] reuses
/// it zero-copy across requests (`P2-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EncodedPemCertHeaderExtension(pub hyper::header::HeaderValue);

/// URL-encodes `pem` and converts it into a [`hyper::header::HeaderValue`] once per connection.
fn precompute_encoded_pem_header(pem: Option<&str>) -> Option<hyper::header::HeaderValue> {
    let pem = pem?;
    let escaped = urlencoding::encode(pem);
    hyper::header::HeaderValue::from_str(escaped.as_ref()).ok()
}

#[derive(Clone)]
enum ServiceSource {
    Static(BoxedCloneService),
    Dynamic(Arc<arc_swap::ArcSwap<BoxedCloneService>>),
}

#[derive(Clone)]
struct DynamicOidState {
    cached_map: Arc<std::collections::HashMap<String, UserRole>>,
    cached_roles: Arc<crate::configuration::RoleVec<6>>,
}

#[derive(Clone)]
struct DynamicOidMapping {
    live: Arc<arc_swap::ArcSwap<std::collections::HashMap<String, UserRole>>>,
    state: Arc<arc_swap::ArcSwap<DynamicOidState>>,
}

fn resolve_roles_from_oids(
    oids: &[String],
    oid_mapping: &std::collections::HashMap<String, UserRole>,
) -> crate::configuration::RoleVec<6> {
    let roles: crate::configuration::RoleVec<6> = oids
        .iter()
        .map(|oid| {
            oid_mapping
                .get(oid)
                .cloned()
                .unwrap_or_else(UserRole::guest)
        })
        .filter(|role| *role != UserRole::guest())
        .collect();

    if roles.is_empty() {
        let mut r = crate::configuration::RoleVec::new();
        r.push(UserRole::guest());
        r
    } else {
        roles
    }
}

pub struct ConnectionHandler {
    /// The fully assembled middleware + routing pipeline (either a fixed
    /// [`BoxedCloneService`] or a live [`arc_swap::ArcSwap`] loaded per request).
    service_source: ServiceSource,

    /// The remote peer's socket address (IP + port), used to populate
    /// `X-Real-IP` and for logging/diagnostics.
    client_addr: SocketAddr,

    /// Pre-computed user roles derived from the client certificate's OIDs.
    ///
    /// Wrapped in [`Arc`] so that cloning the handler for each request on
    /// the same connection is a cheap pointer bump instead of a `Vec` copy.
    /// Defaults to `[UserRole::Guest]` when no recognized OID is found.
    client_roles: Arc<crate::configuration::RoleVec<6>>,

    /// Optional live `oid_mapping` reference used to detect `SIGHUP` role-table
    /// updates via a single `Arc::ptr_eq` check per request.
    dynamic_oid_mapping: Option<DynamicOidMapping>,

    /// The client's full certificate in PEM format (shared across clones).
    client_cert_pem: Option<Arc<str>>,

    /// Pre-encoded URL-escaped PEM client certificate header value computed once per connection (`P2-05`).
    encoded_pem_header: Option<hyper::header::HeaderValue>,

    /// The client's Subject Alternative Name (SAN, shared across clones).
    client_cert_san: Option<Arc<str>>,

    /// The raw OID suffixes extracted from the client certificate.
    client_oids: Arc<Vec<String>>,

    /// Optional negotiated TLS SNI (or configured tunnel `sni_domain`) for this connection.
    ///
    /// When `Some`, [`ConnectionHandler::handle`] enforces RFC 9113 §8.3.1 / §9.1.2 and
    /// RFC 9114 §4.3.1 authority-to-SNI binding and rejects coalesced or misdirected
    /// requests for other hosts with `421 Misdirected Request` before middleware dispatch.
    expected_sni: Option<Arc<str>>,
}

impl ConnectionHandler {
    /// Creates a new `ConnectionHandler`, performing the **OID → Role mapping**
    /// once at connection establishment time.
    ///
    /// The mapping is intentionally done here — not per-request — because it
    /// involves a global config lookup and allocation. Doing it once and
    /// sharing the result via [`Arc`] avoids repeated work for every request
    /// on the same connection.
    ///
    /// # Arguments
    ///
    /// * `service` – The boxed, cloneable Tower service stack.
    /// * `addr`    – The remote peer's socket address.
    /// * `oids`    – OID strings extracted from the client's X.509 certificate.
    ///
    /// Each OID is mapped to a [`UserRole`] via the global config.
    ///
    /// # Role resolution logic
    ///
    /// 1. Map every OID to a [`UserRole`] using [`Config::map_oid_to_role`].
    /// 2. Filter out [`UserRole::Guest`] (the default/fallback role).
    /// 3. If no meaningful roles remain, fall back to `[UserRole::Guest]`.
    pub fn new(
        service: BoxedCloneService,
        addr: SocketAddr,
        oids: Vec<String>,
        client_cert_pem: Option<String>,
        client_cert_san: Option<String>,
        oid_mapping: Arc<std::collections::HashMap<String, UserRole>>,
    ) -> Self {
        let final_roles = resolve_roles_from_oids(&oids, &oid_mapping);
        let client_cert_pem = client_cert_pem.map(Arc::<str>::from);
        let encoded_pem_header = precompute_encoded_pem_header(client_cert_pem.as_deref());

        Self {
            service_source: ServiceSource::Static(service),
            client_addr: addr,
            client_roles: Arc::new(final_roles),
            dynamic_oid_mapping: None,
            client_cert_pem,
            encoded_pem_header,
            client_cert_san: client_cert_san.map(Arc::<str>::from),
            client_oids: Arc::new(oids),
            expected_sni: None,
        }
    }

    /// Creates a `ConnectionHandler` backed by a live [`arc_swap::ArcSwap`] service
    /// stack so long-lived HTTP/1.1, HTTP/2, and tunneled connections automatically
    /// pick up hot-reloaded middleware and routing pipelines on every request.
    pub fn with_dynamic_stack(
        dynamic_stack: Arc<arc_swap::ArcSwap<BoxedCloneService>>,
        addr: SocketAddr,
        oids: Vec<String>,
        client_cert_pem: Option<String>,
        client_cert_san: Option<String>,
        oid_mapping: Arc<std::collections::HashMap<String, UserRole>>,
    ) -> Self {
        let final_roles = resolve_roles_from_oids(&oids, &oid_mapping);
        let client_cert_pem = client_cert_pem.map(Arc::<str>::from);
        let encoded_pem_header = precompute_encoded_pem_header(client_cert_pem.as_deref());

        Self {
            service_source: ServiceSource::Dynamic(dynamic_stack),
            client_addr: addr,
            client_roles: Arc::new(final_roles),
            dynamic_oid_mapping: None,
            client_cert_pem,
            encoded_pem_header,
            client_cert_san: client_cert_san.map(Arc::<str>::from),
            client_oids: Arc::new(oids),
            expected_sni: None,
        }
    }

    /// Like [`ConnectionHandler::with_dynamic_stack`], but also tracks a live
    /// [`arc_swap::ArcSwap`] OID-to-role map.
    ///
    /// On the hot path, each request performs a single `Arc::ptr_eq` check against
    /// the connection's cached map and only recomputes roles if a `SIGHUP` reload
    /// replaced the OID mapping table.
    pub fn with_dynamic_stack_and_oids(
        dynamic_stack: Arc<arc_swap::ArcSwap<BoxedCloneService>>,
        addr: SocketAddr,
        oids: Vec<String>,
        client_cert_pem: Option<String>,
        client_cert_san: Option<String>,
        oid_mapping: Arc<arc_swap::ArcSwap<std::collections::HashMap<String, UserRole>>>,
    ) -> Self {
        let dynamic_oid_mapping = if oids.is_empty() {
            None
        } else {
            let cached_map = oid_mapping.load_full();
            let initial_roles = Arc::new(resolve_roles_from_oids(&oids, &cached_map));
            let state = Arc::new(arc_swap::ArcSwap::from_pointee(DynamicOidState {
                cached_map,
                cached_roles: initial_roles,
            }));
            Some(DynamicOidMapping {
                live: oid_mapping,
                state,
            })
        };
        let final_roles = match dynamic_oid_mapping {
            Some(ref dyn_oid) => Arc::clone(&dyn_oid.state.load().cached_roles),
            None => {
                let mut guest = crate::configuration::RoleVec::new();
                guest.push(UserRole::guest());
                Arc::new(guest)
            }
        };
        let client_cert_pem = client_cert_pem.map(Arc::<str>::from);
        let encoded_pem_header = precompute_encoded_pem_header(client_cert_pem.as_deref());

        Self {
            service_source: ServiceSource::Dynamic(dynamic_stack),
            client_addr: addr,
            client_roles: final_roles,
            dynamic_oid_mapping,
            client_cert_pem,
            encoded_pem_header,
            client_cert_san: client_cert_san.map(Arc::<str>::from),
            client_oids: Arc::new(oids),
            expected_sni: None,
        }
    }

    /// Creates a `ConnectionHandler` that **reuses** an already-resolved
    /// role list.
    ///
    /// This is the preferred constructor when handling a second (or Nth)
    /// request on the same connection, because the roles were already
    /// computed during the first [`ConnectionHandler::new`] call.
    ///
    /// # Arguments
    ///
    /// * `service` – The boxed, cloneable Tower service stack.
    /// * `addr`    – The remote peer's socket address.
    /// * `roles`   – A shared, pre-computed role vector (cheap `Arc` clone).
    pub fn new_shared(
        service: BoxedCloneService,
        addr: SocketAddr,
        roles: Arc<crate::configuration::RoleVec<6>>, // Pass roles, not OIDs
        client_cert_pem: Option<String>,
        client_cert_san: Option<String>,
        client_oids: Arc<Vec<String>>,
    ) -> Self {
        let client_cert_pem = client_cert_pem.map(Arc::<str>::from);
        let encoded_pem_header = precompute_encoded_pem_header(client_cert_pem.as_deref());

        Self {
            service_source: ServiceSource::Static(service),
            client_addr: addr,
            client_roles: roles,
            dynamic_oid_mapping: None,
            client_cert_pem,
            encoded_pem_header,
            client_cert_san: client_cert_san.map(Arc::<str>::from),
            client_oids,
            expected_sni: None,
        }
    }

    /// Like [`ConnectionHandler::new_shared`], but loads the current service stack
    /// from `dynamic_stack` on execution.
    pub fn with_dynamic_stack_shared(
        dynamic_stack: Arc<arc_swap::ArcSwap<BoxedCloneService>>,
        addr: SocketAddr,
        roles: Arc<crate::configuration::RoleVec<6>>,
        client_cert_pem: Option<String>,
        client_cert_san: Option<String>,
        client_oids: Arc<Vec<String>>,
    ) -> Self {
        let client_cert_pem = client_cert_pem.map(Arc::<str>::from);
        let encoded_pem_header = precompute_encoded_pem_header(client_cert_pem.as_deref());
        Self::with_dynamic_stack_shared_arc(
            dynamic_stack,
            addr,
            roles,
            client_cert_pem,
            encoded_pem_header,
            client_cert_san.map(Arc::<str>::from),
            client_oids,
        )
    }

    /// Internal zero-allocation variant sharing pre-allocated `Arc<str>` cert metadata
    /// and pre-encoded PEM [`hyper::header::HeaderValue`] across multiplexed HTTP/3 streams
    /// on the same connection.
    pub(crate) fn with_dynamic_stack_shared_arc(
        dynamic_stack: Arc<arc_swap::ArcSwap<BoxedCloneService>>,
        addr: SocketAddr,
        roles: Arc<crate::configuration::RoleVec<6>>,
        client_cert_pem: Option<Arc<str>>,
        encoded_pem_header: Option<hyper::header::HeaderValue>,
        client_cert_san: Option<Arc<str>>,
        client_oids: Arc<Vec<String>>,
    ) -> Self {
        Self {
            service_source: ServiceSource::Dynamic(dynamic_stack),
            client_addr: addr,
            client_roles: roles,
            dynamic_oid_mapping: None,
            client_cert_pem,
            encoded_pem_header,
            client_cert_san,
            client_oids,
            expected_sni: None,
        }
    }

    /// Binds this connection handler to a negotiated TLS SNI (or tunnel `sni_domain`).
    ///
    /// When `expected_sni` is `Some`, every HTTP request whose `:authority` / `Host`
    /// does not match `expected_sni` (ASCII case-insensitively, ignoring an optional
    /// `:port` and trailing DNS `.`) is immediately answered with
    /// `421 Misdirected Request` (`Cache-Control: no-store`).
    #[must_use]
    pub fn with_expected_sni(mut self, expected_sni: Option<Arc<str>>) -> Self {
        self.expected_sni = expected_sni;
        self
    }

    /// Processes a single HTTP request through the full middleware pipeline by consuming `self`.
    ///
    /// Delegates directly to [`ConnectionHandler::handle_ref`]; multiplexed callers that share a
    /// single [`Arc<ConnectionHandler>`] across streams (such as HTTP/3) can call
    /// [`ConnectionHandler::handle_ref`] directly to avoid cloning per-connection `Arc` fields.
    ///
    /// # Processing steps
    ///
    /// 1. **Inject client IP** – Inserts the [`SocketAddr`] into the request
    ///    extensions so downstream layers (e.g. the router) can set
    ///    `X-Real-IP`.
    /// 2. **Inject user roles** – Clones the [`Arc<RoleVec<6>>`] into the
    ///    request extensions (zero-cost pointer bump). The router's RBAC
    ///    check reads these roles later.
    /// 3. **Dispatch** – Forwards the enriched request to the inner service
    ///    stack and awaits its response.
    /// 4. **Default caching fallback** – Injects a defensive `Cache-Control: no-store`
    ///    header on non-gRPC HTTP responses only if neither the middleware stack (e.g.
    ///    `CacheLayer`) nor the upstream/StaticFiles service already supplied an explicit
    ///    `Cache-Control` directive.
    ///
    /// # Arguments
    ///
    /// * `req` – The inbound request with a [`SrvBody`] (already box-erased).
    ///
    /// # Errors
    ///
    /// Returns `Err(SrvError)` if the inner service stack returns an error.
    pub async fn handle(
        self,
        req: Request<SrvBody>,
    ) -> Result<Response<ServiceRespBody>, SrvError> {
        self.handle_ref(req).await
    }

    /// Processes a single HTTP request through the full middleware pipeline via shared reference.
    ///
    /// Because [`ConnectionHandler`] is `Send + Sync`, multiplexed transports (such as HTTP/3)
    /// can wrap one [`ConnectionHandler`] per connection in an [`Arc`] and invoke `handle_ref`
    /// from each stream task with only a single atomic refcount increment per request.
    ///
    /// # Errors
    ///
    /// Returns `Err(SrvError)` if the inner service stack returns an error.
    #[tracing::instrument(name = "handle", skip(self, req), fields(client_addr = %self.client_addr), err)]
    pub async fn handle_ref(
        &self,
        mut req: Request<SrvBody>,
    ) -> Result<Response<ServiceRespBody>, SrvError> {
        let is_head_request = req.method() == hyper::Method::HEAD;

        // 0. RFC 9113 §8.3.1 / §9.1.2 & RFC 9114 §4.3.1: enforce SNI-to-authority binding
        // before entering the middleware pipeline so coalesced connections open a dedicated
        // TLS connection with the matching SNI instead of hitting another server's 403 rules.
        if let Some(ref sni) = self.expected_sni {
            let expected_host = normalize_sni_host(sni);
            if !expected_host.is_empty() {
                let matches_sni = extract_effective_request_host(&req)
                    .is_some_and(|req_host| req_host.eq_ignore_ascii_case(expected_host));
                if !matches_sni {
                    tracing::warn!(
                        client_addr = %self.client_addr,
                        tls_sni = %expected_host,
                        method = %req.method(),
                        uri = %req.uri(),
                        host_header = ?req.headers().get(hyper::header::HOST),
                        "421 Misdirected Request: request target host does not match negotiated TLS SNI"
                    );
                    let resp = build_misdirected_request_response();
                    return Ok(if is_head_request {
                        strip_body_for_head(resp)
                    } else {
                        resp
                    });
                }
            }
        }

        req.extensions_mut().insert(self.client_addr);

        // 2. Zero-cost injection on the hot path (`Arc::ptr_eq` check when dynamic OIDs are used).
        let roles_to_inject = if let Some(ref dyn_oid) = self.dynamic_oid_mapping {
            let current_map = dyn_oid.live.load_full();
            let cached = dyn_oid.state.load();
            if Arc::ptr_eq(&current_map, &cached.cached_map) {
                Arc::clone(&cached.cached_roles)
            } else {
                let new_roles = Arc::new(resolve_roles_from_oids(&self.client_oids, &current_map));
                dyn_oid.state.store(Arc::new(DynamicOidState {
                    cached_map: current_map,
                    cached_roles: Arc::clone(&new_roles),
                }));
                new_roles
            }
        } else {
            Arc::clone(&self.client_roles)
        };
        req.extensions_mut().insert(roles_to_inject);

        // 3. Inject cert information if present (only bumps refcounts for populated fields)
        if let Some(ref pem) = self.client_cert_pem {
            req.extensions_mut().insert(PemCertExtension(Arc::clone(pem)));
        }
        if let Some(ref encoded_pem_hdr) = self.encoded_pem_header {
            req.extensions_mut()
                .insert(EncodedPemCertHeaderExtension(encoded_pem_hdr.clone()));
        }
        if let Some(ref san) = self.client_cert_san {
            req.extensions_mut().insert(SanCertExtension(Arc::clone(san)));
        }

        // 4. Inject raw OIDs for downstream services (e.g. IdP) to embed in JWTs
        if !self.client_oids.is_empty() {
            req.extensions_mut()
                .insert(OidCertExtension(Arc::clone(&self.client_oids)));
        }

        // === gRPC Client Protocol Negotiation Check ===
        // Native gRPC requests (`content-type: application/grpc*`) cannot parse HTTP plain-text
        // short-circuit bodies from Tower middlewares (e.g. `403 Forbidden`, `401`, `429`, `413`).
        let is_grpc_request = req
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_grpc_content_type);

        let mut inner_service = match self.service_source {
            ServiceSource::Static(ref svc) => svc.clone(),
            ServiceSource::Dynamic(ref stack) => (**stack.load()).clone(),
        };

        // Tower service contract: poll_ready() MUST be called before call().
        // This is critical for layers like ConcurrencyLimit that acquire a
        // semaphore permit during poll_ready() and assert it exists in call().
        // Most layers silently accept skipping this, but ConcurrencyLimit panics.
        futures::future::poll_fn(|cx| inner_service.poll_ready(cx)).await?;

        let mut resp = inner_service.call(req).await?;

        if is_grpc_request && !resp.status().is_success() {
            let already_grpc = resp.headers().contains_key("grpc-status")
                || resp
                    .headers()
                    .get(hyper::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(is_grpc_content_type);
            if !already_grpc {
                resp = translate_http_error_to_grpc(resp).await;
            }
        }

        // === Universal Response Headers (pre-computed, zero-parse overhead) ===
        let is_grpc_response = resp
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_grpc_content_type);
        if !is_grpc_response {
            resp.headers_mut()
                .entry(hyper::header::CACHE_CONTROL)
                .or_insert(CACHE_CTL_VALUE);
        }

        if is_head_request {
            resp = strip_body_for_head(resp);
        }

        Ok(resp)
    }
}

/// Replaces the response body with an [`Empty`](http_body_util::Empty) stream for `HEAD`
/// requests (RFC 9110 §9.3.2 / RFC 9113 §8.1), preserving an explicit or exact-hinted
/// `Content-Length` header while ensuring no HTTP/2 or HTTP/3 `DATA` frames are emitted.
fn strip_body_for_head(resp: Response<ServiceRespBody>) -> Response<ServiceRespBody> {
    use http_body::Body as _;
    let exact_len = resp.body().size_hint().exact();
    let (mut parts, _body) = resp.into_parts();
    if let Some(len) = exact_len
        && len > 0
        && !parts.headers.contains_key(hyper::header::CONTENT_LENGTH)
    {
        parts.headers.insert(
            hyper::header::CONTENT_LENGTH,
            hyper::header::HeaderValue::from(len),
        );
    }
    let empty_body: ServiceRespBody = http_body_util::Empty::<Bytes>::new()
        .map_err(SrvError::from)
        .boxed();
    Response::from_parts(parts, empty_body)
}

/// Normalizes a hostname or SNI value by trimming surrounding ASCII whitespace
/// and stripping a single optional trailing DNS root dot (`.`).
#[inline]
pub(crate) fn normalize_sni_host(sni: &str) -> &str {
    let trimmed = sni.trim();
    trimmed.strip_suffix('.').unwrap_or(trimmed)
}

/// Extracts and normalizes the host portion of an HTTP `Host` header or URI `:authority`.
///
/// Handles IPv6 bracketed literals (`[::1]:8443` -> `[::1]`), `host:port`,
/// and a single optional trailing DNS dot (`example.com.:443` -> `example.com`).
/// Returns `None` for empty strings, invalid ports, userinfo (`@`), paths, or whitespace.
#[inline]
pub(crate) fn parse_authority_host(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\' | b' ' | b'\t'))
    {
        return None;
    }

    if trimmed.starts_with('[') {
        let close = trimmed.find(']')?;
        let host_part = &trimmed[..=close];
        if host_part.len() <= 2 {
            return None;
        }
        let rest = &trimmed[close + 1..];
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return None;
            }
        }
        return Some(host_part);
    }

    let host_part = if let Some((h, port_str)) = trimmed.split_once(':') {
        if h.is_empty() || h.contains(':') || port_str.is_empty() || port_str.parse::<u16>().is_err()
        {
            return None;
        }
        h
    } else {
        trimmed
    };

    let host = host_part.strip_suffix('.').unwrap_or(host_part);
    if host.is_empty() { None } else { Some(host) }
}

/// Resolves the effective request target host from the HTTP request's URI `:authority`
/// and `Host` header(s).
///
/// Returns `None` when neither `:authority` nor `Host` is present, multiple `Host`
/// headers are present (RFC 9112 §3.2), either value is syntactically invalid or
/// non-ASCII, or `:authority` and `Host` disagree on the host name.
fn extract_effective_request_host(req: &Request<SrvBody>) -> Option<&str> {
    let mut host_headers = req.headers().get_all(hyper::header::HOST).iter();
    let header_host = match host_headers.next() {
        Some(first) => {
            if host_headers.next().is_some() {
                return None;
            }
            Some(parse_authority_host(first.to_str().ok()?)?)
        }
        None => None,
    };

    let uri_host = match req.uri().authority() {
        Some(auth) => Some(parse_authority_host(auth.as_str())?),
        None => None,
    };

    match (uri_host, header_host) {
        (Some(u), Some(h)) => {
            if u.eq_ignore_ascii_case(h) {
                Some(u)
            } else {
                None
            }
        }
        (Some(u), None) => Some(u),
        (None, Some(h)) => Some(h),
        (None, None) => None,
    }
}

/// Builds a `421 Misdirected Request` response with `Cache-Control: no-store`.
fn build_misdirected_request_response() -> Response<ServiceRespBody> {
    let body: ServiceRespBody = http_body_util::Full::new(Bytes::from_static(b"Misdirected Request"))
        .map_err(SrvError::from)
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = hyper::StatusCode::MISDIRECTED_REQUEST;
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(hyper::header::CACHE_CONTROL, CACHE_CTL_VALUE);
    resp
}

/// Returns `true` if `content_type` designates a native gRPC-over-HTTP/2 stream
/// (`application/grpc` or `application/grpc+<subtype>`, ignoring optional `; params`).
#[inline]
pub(crate) fn is_grpc_content_type(content_type: &str) -> bool {
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim();
    const PREFIX_PLUS: &str = "application/grpc+";
    media_type.eq_ignore_ascii_case("application/grpc")
        || (media_type.len() > PREFIX_PLUS.len()
            && media_type[..PREFIX_PLUS.len()].eq_ignore_ascii_case(PREFIX_PLUS))
}

/// Maps HTTP error status codes from Tower middleware short-circuits to canonical gRPC status codes.
#[inline]
fn map_http_status_to_grpc_code(status: hyper::StatusCode) -> &'static str {
    match status {
        hyper::StatusCode::BAD_REQUEST => "3",            // INVALID_ARGUMENT
        hyper::StatusCode::UNAUTHORIZED => "16",          // UNAUTHENTICATED
        hyper::StatusCode::FORBIDDEN => "7",              // PERMISSION_DENIED
        hyper::StatusCode::NOT_FOUND
        | hyper::StatusCode::METHOD_NOT_ALLOWED
        | hyper::StatusCode::NOT_IMPLEMENTED => "12",     // UNIMPLEMENTED
        hyper::StatusCode::REQUEST_TIMEOUT
        | hyper::StatusCode::GATEWAY_TIMEOUT => "4",      // DEADLINE_EXCEEDED
        hyper::StatusCode::PAYLOAD_TOO_LARGE
        | hyper::StatusCode::TOO_MANY_REQUESTS => "8",    // RESOURCE_EXHAUSTED
        hyper::StatusCode::BAD_GATEWAY
        | hyper::StatusCode::SERVICE_UNAVAILABLE => "14", // UNAVAILABLE
        _ => "13",                                        // INTERNAL
    }
}

/// Converts a non-gRPC HTTP error response (e.g. `403 Forbidden` plain-text body from `IpFilterLayer`)
/// into a gRPC Trailers-Only error response (`content-type: application/grpc`, `grpc-status`,
/// `grpc-message`, and empty body) while preserving existing security/tracing headers.
async fn translate_http_error_to_grpc(resp: Response<ServiceRespBody>) -> Response<ServiceRespBody> {
    let (mut parts, mut body) = resp.into_parts();
    let status = parts.status;
    let grpc_code = map_http_status_to_grpc_code(status);

    // Read at most 512 bytes for a clean `grpc-message` instead of letting gRPC clients
    // try to frame the plain-text body as Protobuf.
    const MAX_MSG_BYTES: usize = 512;
    let mut msg_buf = Vec::with_capacity(64);
    while msg_buf.len() < MAX_MSG_BYTES {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    let take = (MAX_MSG_BYTES - msg_buf.len()).min(data.len());
                    msg_buf.extend_from_slice(&data[..take]);
                }
            }
            Some(Err(_)) | None => break,
        }
    }

    let raw_msg = String::from_utf8_lossy(&msg_buf);
    let trimmed = raw_msg.trim();
    let msg_text = if trimmed.is_empty() {
        status.canonical_reason().unwrap_or("gRPC Error")
    } else {
        trimmed
    };

    parts.headers.remove(hyper::header::CONTENT_LENGTH);
    parts.headers.remove(hyper::header::CONTENT_ENCODING);
    parts.headers.insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/grpc"),
    );
    parts.headers.insert(
        "grpc-status",
        hyper::header::HeaderValue::from_static(grpc_code),
    );
    let encoded_msg = urlencoding::encode(msg_text);
    if let Ok(msg_val) = hyper::header::HeaderValue::from_str(encoded_msg.as_ref()) {
        parts.headers.insert("grpc-message", msg_val);
    }

    let empty_body: ServiceRespBody = http_body_util::Empty::<Bytes>::new()
        .map_err(SrvError::from)
        .boxed();
    Response::from_parts(parts, empty_body)
}

// ── Hyper Service Implementation ─────────────────────────────────────────────
//
// This is the entry point that Hyper's HTTP/1.1 and HTTP/2 connection drivers
// call for every incoming request. It adapts the native `Incoming` body type
// to our unified `SrvBody` and delegates to `ConnectionHandler::handle`.

impl hyper::service::Service<Request<Incoming>> for ConnectionHandler {
    type Response = Response<ServiceRespBody>;
    type Error = SrvError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    /// Called by Hyper's connection driver for each incoming HTTP request.
    ///
    /// Performs three steps:
    /// 1. **Decompose** the request into head (`parts`) and body.
    /// 2. **Box-erase** the [`Incoming`] body into a [`SrvBody`] so it is
    ///    compatible with the Tower service stack.
    /// 3. **Clone** `self` and spawn the actual processing inside a pinned
    ///    future, because `Service::call` takes `&self` but
    ///    [`ConnectionHandler::handle`] consumes `self` for `Send` safety.
    fn call(&self, req: Request<Incoming>) -> Self::Future {
        let (parts, body) = req.into_parts();
        let boxed_body = IdleTimeoutBody::new(body, DEFAULT_BODY_FRAME_TIMEOUT).boxed();
        let req = Request::from_parts(parts, boxed_body);
        let this = self.clone();
        Box::pin(async move { this.handle(req).await })
    }
}

/// Manual [`Clone`] implementation for [`ConnectionHandler`].
///
/// All fields are cheaply cloneable:
/// - `inner_service` – [`BoxCloneService`] clones via an internal `Arc`.
/// - `client_addr` – [`SocketAddr`] is `Copy`.
/// - `client_roles` – [`Arc<Vec<UserRole>>`] is a pointer bump.
impl Clone for ConnectionHandler {
    fn clone(&self) -> Self {
        Self {
            service_source: self.service_source.clone(),
            client_addr: self.client_addr,
            client_roles: self.client_roles.clone(),
            dynamic_oid_mapping: self.dynamic_oid_mapping.clone(),
            client_cert_pem: self.client_cert_pem.clone(),
            encoded_pem_header: self.encoded_pem_header.clone(),
            client_cert_san: self.client_cert_san.clone(),
            client_oids: self.client_oids.clone(),
            expected_sni: self.expected_sni.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configuration::{RoleVec, UserRole};
    use arc_swap::ArcSwap;
    use http_body_util::Full;
    use std::collections::HashMap;
    use tower::service_fn;

    #[test]
    fn test_reexported_claims_matches_common_claims() {
        let claims: super::Claims = common::Claims {
            sub: "embedder".to_string(),
            iss: "praeco-idp".to_string(),
            aud: Some("api".to_string()),
            exp: 1_900_000_000,
            oids: vec!["1".to_string()],
            jti: None,
        };
        assert_eq!(claims.sub, "embedder");
    }

    #[tokio::test]
    async fn test_connection_handler_dynamic_stack_and_oids_updates_per_request() {
        let echo_role_svc = |tag: &'static str| {
            service_fn(move |req: Request<SrvBody>| async move {
                let roles = req
                    .extensions()
                    .get::<Arc<RoleVec<6>>>()
                    .expect("roles extension present");
                let role_name = roles
                    .first()
                    .map(|r| r.0.as_str())
                    .unwrap_or("none")
                    .to_string();
                let payload = format!("{tag}:{role_name}");
                let body = Full::new(Bytes::from(payload)).map_err(SrvError::from).boxed();
                Ok::<Response<ServiceRespBody>, SrvError>(Response::new(body))
            })
            .boxed_clone_sync()
        };

        let dynamic_stack = Arc::new(ArcSwap::from_pointee(echo_role_svc("v1")));
        let mut initial_oids = HashMap::new();
        initial_oids.insert("1".to_string(), UserRole("User".to_string()));
        let live_oid_map = Arc::new(ArcSwap::from_pointee(initial_oids));

        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let handler = ConnectionHandler::with_dynamic_stack_and_oids(
            dynamic_stack.clone(),
            peer,
            vec!["1".to_string()],
            None,
            None,
            live_oid_map.clone(),
        );

        // Request 1 on long-lived connection sees stack v1 and role "User"
        let req1 = Request::builder()
            .uri("/test")
            .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())
            .unwrap();
        let resp1 = handler.clone().handle(req1).await.unwrap();
        let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body1[..], b"v1:User");

        // Simulate SIGHUP hot-reload of both service stack and oid_mapping
        dynamic_stack.store(Arc::new(echo_role_svc("v2")));
        let mut updated_oids = HashMap::new();
        updated_oids.insert("1".to_string(), UserRole("Admin".to_string()));
        live_oid_map.store(Arc::new(updated_oids));

        // Request 2 on the SAME ConnectionHandler sees stack v2 and updated role "Admin"
        let req2 = Request::builder()
            .uri("/test")
            .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())
            .unwrap();
        let resp2 = handler.clone().handle(req2).await.unwrap();
        let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body2[..], b"v2:Admin");
    }

    #[tokio::test]
    async fn test_idle_timeout_body_aborts_stalled_upload_and_allows_timely_chunks() {
        use tokio::sync::mpsc;

        struct ChannelBody {
            rx: mpsc::Receiver<Result<http_body::Frame<Bytes>, SrvError>>,
        }
        impl http_body::Body for ChannelBody {
            type Data = Bytes;
            type Error = SrvError;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
                self.rx.poll_recv(cx)
            }
        }

        // 1. Chunk arrives within idle timeout -> succeeds, then stalls past timeout -> ClientAborted
        let (tx, rx) = mpsc::channel(2);
        tx.send(Ok(http_body::Frame::data(Bytes::from_static(b"chunk1"))))
            .await
            .unwrap();
        let timed = IdleTimeoutBody::new(ChannelBody { rx }, Duration::from_millis(60));
        tokio::pin!(timed);

        let first = timed.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap(), Bytes::from_static(b"chunk1"));

        // Keep sender alive without sending a second chunk -> idle timer fires
        let err = timed.frame().await.unwrap().unwrap_err();
        assert!(matches!(err, SrvError::ClientAborted(_)));
        drop(tx);
    }

    #[test]
    fn test_infallible_response_and_poll_ready_response_fallback() {
        let body = Full::new(Bytes::from_static(b"ok"))
            .map_err(SrvError::from)
            .boxed();
        let resp = build_infallible_response(
            hyper::StatusCode::CREATED,
            Some(hyper::header::HeaderValue::from_static("text/plain")),
            body,
        );
        assert_eq!(resp.status(), hyper::StatusCode::CREATED);
        assert_eq!(
            resp.headers().get(hyper::header::CONTENT_TYPE).unwrap(),
            "text/plain"
        );

        let mut slot = Some(resp);
        match poll_ready_response::<SrvError>(&mut slot) {
            Poll::Ready(Ok(r)) => assert_eq!(r.status(), hyper::StatusCode::CREATED),
            _ => panic!("expected Poll::Ready(Ok)"),
        }
        // Second poll on empty slot yields 500 Internal Server Error instead of panicking
        match poll_ready_response::<SrvError>(&mut slot) {
            Poll::Ready(Ok(r)) => assert_eq!(r.status(), hyper::StatusCode::INTERNAL_SERVER_ERROR),
            _ => panic!("expected Poll::Ready(Ok(500))"),
        }
    }

    #[tokio::test]
    async fn test_connection_handler_shares_cert_extensions_zero_copy()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Mutex;

        type CapturedCertExtensions = (
            Arc<str>,
            Arc<str>,
            Arc<Vec<String>>,
        );

        let captured: Arc<Mutex<Vec<CapturedCertExtensions>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let inspect_svc = tower::service_fn(move |req: Request<SrvBody>| {
            let captured = Arc::clone(&captured_clone);
            async move {
                let pem = req
                    .extensions()
                    .get::<PemCertExtension>()
                    .map(|ext| Arc::clone(&ext.0))
                    .ok_or_else(|| SrvError::Other("missing PemCertExtension".into()))?;
                let encoded_pem = req
                    .extensions()
                    .get::<EncodedPemCertHeaderExtension>()
                    .map(|ext| ext.0.clone())
                    .ok_or_else(|| {
                        SrvError::Other("missing EncodedPemCertHeaderExtension".into())
                    })?;
                assert_eq!(
                    encoded_pem.as_bytes(),
                    urlencoding::encode(&pem).as_bytes()
                );
                let san = req
                    .extensions()
                    .get::<SanCertExtension>()
                    .map(|ext| Arc::clone(&ext.0))
                    .ok_or_else(|| SrvError::Other("missing SanCertExtension".into()))?;
                let oids = req
                    .extensions()
                    .get::<OidCertExtension>()
                    .map(|ext| Arc::clone(&ext.0))
                    .ok_or_else(|| SrvError::Other("missing OidCertExtension".into()))?;

                let mut guard = captured
                    .lock()
                    .map_err(|_| SrvError::Other("mutex poisoned".into()))?;
                guard.push((pem, san, oids));

                Ok::<_, SrvError>(Response::new(
                    Full::new(Bytes::from_static(b"ok"))
                        .map_err(SrvError::from)
                        .boxed(),
                ))
            }
        });

        let addr: SocketAddr = "127.0.0.1:4242".parse()?;
        let handler = ConnectionHandler::new(
            BoxedCloneService::new(inspect_svc),
            addr,
            vec!["1.2.3.4".to_string(), "5.6.7.8".to_string()],
            Some("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----".to_string()),
            Some("device@praeco.internal".to_string()),
            Arc::new(HashMap::new()),
        );

        for _ in 0..2 {
            let req = Request::builder()
                .uri("/test")
                .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())?;
            let resp = handler.clone().handle(req).await?;
            assert_eq!(resp.status(), hyper::StatusCode::OK);
        }

        let guard = captured
            .lock()
            .map_err(|_| "mutex poisoned")?;
        assert_eq!(guard.len(), 2);
        let (pem1, san1, oids1) = &guard[0];
        let (pem2, san2, oids2) = &guard[1];
        assert!(Arc::ptr_eq(pem1, pem2));
        assert!(Arc::ptr_eq(san1, san2));
        assert!(Arc::ptr_eq(oids1, oids2));

        // Verify trait ergonomics (Deref, AsRef, PartialEq) on From-constructed extensions
        let pem_from = PemCertExtension::from("abc");
        let san_from = SanCertExtension::from(String::from("san"));
        let oid_from = OidCertExtension::from(vec!["1.2.3".to_string()]);
        assert_eq!(&*pem_from, "abc");
        assert_eq!(san_from.as_ref(), "san");
        assert_eq!(&*oid_from, &["1.2.3".to_string()]);

        Ok(())
    }

    #[tokio::test]
    async fn test_s04_connection_handler_cache_control_fallback_and_grpc_skip()
    -> Result<(), Box<dyn std::error::Error>> {
        let svc = tower::service_fn(|req: Request<SrvBody>| async move {
            let mut b = Response::builder().status(hyper::StatusCode::OK);
            match req.uri().path() {
                "/static/logo.png" => {
                    b = b
                        .header(hyper::header::CONTENT_TYPE, "image/png")
                        .header(hyper::header::CACHE_CONTROL, "public, max-age=3600");
                }
                "/pkg.Service/Call" => {
                    b = b.header(hyper::header::CONTENT_TYPE, "application/grpc");
                }
                _ => {
                    b = b.header(hyper::header::CONTENT_TYPE, "application/json");
                }
            }
            Ok::<_, SrvError>(
                b.body(
                    Full::new(Bytes::from_static(b"ok"))
                        .map_err(SrvError::from)
                        .boxed(),
                )
                .unwrap(),
            )
        });

        let addr: SocketAddr = "127.0.0.1:4243".parse()?;
        let handler = ConnectionHandler::new(
            BoxedCloneService::new(svc),
            addr,
            vec![],
            None,
            None,
            Arc::new(HashMap::new()),
        );

        // 1. Default non-gRPC response without Cache-Control receives fallback no-store
        let r_api = handler
            .clone()
            .handle(
                Request::builder()
                    .uri("/api/items")
                    .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())?,
            )
            .await?;
        assert_eq!(
            r_api
                .headers()
                .get(hyper::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // 2. Explicit Cache-Control header from StaticFiles / backend is preserved
        let r_static = handler
            .clone()
            .handle(
                Request::builder()
                    .uri("/static/logo.png")
                    .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())?,
            )
            .await?;
        assert_eq!(
            r_static
                .headers()
                .get(hyper::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=3600")
        );

        // 3. Native gRPC responses do not receive an injected Cache-Control: no-store header
        let r_grpc = handler
            .clone()
            .handle(
                Request::builder()
                    .uri("/pkg.Service/Call")
                    .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())?,
            )
            .await?;
        assert!(r_grpc.headers().get(hyper::header::CACHE_CONTROL).is_none());

        Ok(())
    }

    #[test]
    fn test_parse_authority_host_and_normalize_sni_host() {
        assert_eq!(normalize_sni_host(" idp.example.test. "), "idp.example.test");
        assert_eq!(parse_authority_host("idp.example.test"), Some("idp.example.test"));
        assert_eq!(parse_authority_host("IDP.EXAMPLE.TEST.:443"), Some("IDP.EXAMPLE.TEST"));
        assert_eq!(parse_authority_host("[::1]:8443"), Some("[::1]"));
        assert_eq!(parse_authority_host("[::1]"), Some("[::1]"));
        assert_eq!(parse_authority_host(""), None);
        assert_eq!(parse_authority_host("."), None);
        assert_eq!(parse_authority_host("user@idp.example.test"), None);
        assert_eq!(parse_authority_host("idp.example.test:notaport"), None);
        assert_eq!(parse_authority_host("127.0.0.1:80:90"), None);
    }

    #[tokio::test]
    async fn test_connection_handler_expected_sni_returns_421_on_mismatch() {
        let echo_svc = service_fn(|_req: Request<SrvBody>| async move {
            let body = Full::new(Bytes::from_static(b"ok")).map_err(SrvError::from).boxed();
            Ok::<Response<ServiceRespBody>, SrvError>(Response::new(body))
        })
        .boxed_clone_sync();

        let peer: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let sni_handler = ConnectionHandler::new(
            echo_svc.clone(),
            peer,
            vec![],
            None,
            None,
            Arc::new(HashMap::new()),
        )
        .with_expected_sni(Some(Arc::from("idp.example.test")));

        // 1. Matching :authority (with uppercase, port, trailing dot) succeeds
        let ok_req = Request::builder()
            .uri("https://IDP.EXAMPLE.TEST.:443/auth/login_page")
            .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())
            .unwrap();
        let ok_resp = sni_handler.clone().handle(ok_req).await.unwrap();
        assert_eq!(ok_resp.status(), hyper::StatusCode::OK);

        // 2. Mismatched coalesced :authority returns 421 Misdirected Request with no-store
        let mismatch_req = Request::builder()
            .uri("https://admin.example.test/admin")
            .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())
            .unwrap();
        let mismatch_resp = sni_handler.clone().handle(mismatch_req).await.unwrap();
        assert_eq!(mismatch_resp.status(), hyper::StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(
            mismatch_resp
                .headers()
                .get(hyper::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // 3. Conflicting :authority and Host header -> 421 Misdirected Request
        let conflict_req = Request::builder()
            .uri("https://idp.example.test/auth/login_page")
            .header(hyper::header::HOST, "admin.example.test")
            .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())
            .unwrap();
        let conflict_resp = sni_handler.clone().handle(conflict_req).await.unwrap();
        assert_eq!(conflict_resp.status(), hyper::StatusCode::MISDIRECTED_REQUEST);

        // 4. Duplicate Host header -> 421 Misdirected Request
        let dup_host_req = Request::builder()
            .uri("/auth/login_page")
            .header(hyper::header::HOST, "idp.example.test")
            .header(hyper::header::HOST, "admin.example.test")
            .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())
            .unwrap();
        let dup_host_resp = sni_handler.clone().handle(dup_host_req).await.unwrap();
        assert_eq!(dup_host_resp.status(), hyper::StatusCode::MISDIRECTED_REQUEST);

        // 5. Missing Host/:authority on SNI-bound connection -> 421 Misdirected Request
        let missing_host_req = Request::builder()
            .uri("/auth/login_page")
            .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())
            .unwrap();
        let missing_host_resp = sni_handler.clone().handle(missing_host_req).await.unwrap();
        assert_eq!(missing_host_resp.status(), hyper::StatusCode::MISDIRECTED_REQUEST);

        // 6. Plain connection without expected_sni (None) remains permissive
        let plain_handler = ConnectionHandler::new(
            echo_svc,
            peer,
            vec![],
            None,
            None,
            Arc::new(HashMap::new()),
        );
        let plain_req = Request::builder()
            .uri("/anything")
            .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())
            .unwrap();
        let plain_resp = plain_handler.handle(plain_req).await.unwrap();
        assert_eq!(plain_resp.status(), hyper::StatusCode::OK);
    }

    #[tokio::test]
    async fn test_head_request_strips_body_while_preserving_content_length() {
        let error_svc = tower::service_fn(|_req: Request<SrvBody>| async move {
            let body: ServiceRespBody = Full::new(Bytes::from_static(b"Bad Gateway"))
                .map_err(SrvError::from)
                .boxed();
            let mut resp = Response::new(body);
            *resp.status_mut() = hyper::StatusCode::BAD_GATEWAY;
            Ok::<_, SrvError>(resp)
        })
        .boxed_clone_sync();

        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let handler = ConnectionHandler::new(
            error_svc,
            peer,
            vec![],
            None,
            None,
            Arc::new(HashMap::new()),
        );

        let head_req = Request::builder()
            .method(hyper::Method::HEAD)
            .uri("/")
            .body(Full::new(Bytes::new()).map_err(SrvError::from).boxed())
            .unwrap();
        let resp = handler.handle(head_req).await.unwrap();
        assert_eq!(resp.status(), hyper::StatusCode::BAD_GATEWAY);
        assert_eq!(
            resp.headers()
                .get(hyper::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("11")
        );
        assert!(
            http_body::Body::is_end_stream(resp.body()),
            "HEAD response body must signal end-of-stream immediately without DATA frames"
        );
        let collected = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(collected.is_empty());
    }
}
