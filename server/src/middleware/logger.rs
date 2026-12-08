//! # Request/Response Logger Middleware
//!
//! Logs every incoming request (method, URI, client IP, user roles) and the
//! outgoing response (status code, headers) through [`tracing`]. This
//! middleware operates at `INFO` level and is typically placed near the outer
//! edge of the service stack so it captures the full picture after
//! authentication and role mapping have run.

// === Standard Library ===
use std::{
    fmt::Debug,
    future::Future,
    pin::Pin,
    sync::Arc, // <--- Added
    task::{Context, Poll},
};

// === External Crates ===
use hyper::{header::HeaderValue, Method, Request, Response};
use pin_project::pin_project;
use tower::{Layer, Service};

// === Internal Modules ===
use crate::ServiceRespBody;
// Import UserRole and LogLevel for extension inspection and optional level gating.
use crate::configuration::{LogLevel, UserRole};

#[inline]
fn logger_allows(min_level: Option<LogLevel>, level: tracing::Level) -> bool {
    if !min_level.is_none_or(|min| min.allows(level)) {
        return false;
    }
    match level {
        tracing::Level::ERROR => tracing::enabled!(tracing::Level::ERROR),
        tracing::Level::WARN => tracing::enabled!(tracing::Level::WARN),
        tracing::Level::INFO => tracing::enabled!(tracing::Level::INFO),
        tracing::Level::DEBUG => tracing::enabled!(tracing::Level::DEBUG),
        tracing::Level::TRACE => tracing::enabled!(tracing::Level::TRACE),
    }
}

/// A Tower Layer that wraps a service with logging functionality.
///
/// Every request is logged on entry (method, URI, client IP, roles) and
/// again on exit (response status and headers).
#[derive(Clone)]
pub struct LoggerLayer {
    /// Server name label included in every log line.
    server_name: &'static str,
    /// Optional per-server minimum log level (`None` inherits global filter).
    min_level: Option<LogLevel>,
}

impl LoggerLayer {
    /// Creates a new `LoggerLayer` inheriting the global log level.
    ///
    /// # Arguments
    ///
    /// * `server_name` – A `'static` label for log output.
    pub fn new(server_name: &'static str) -> Self {
        Self::with_level(server_name, None)
    }

    /// Creates a new `LoggerLayer` with an explicit optional minimum [`LogLevel`].
    ///
    /// Passing `None` preserves the default global log-level behavior.
    pub fn with_level(server_name: &'static str, min_level: Option<LogLevel>) -> Self {
        Self {
            server_name,
            min_level,
        }
    }
}

impl<S> Layer<S> for LoggerLayer {
    type Service = LoggerService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        LoggerService {
            inner,
            server_name: self.server_name,
            min_level: self.min_level,
        }
    }
}

/// Middleware service that logs requests/responses and inspects extensions.
///
/// On the request side it reads:
/// * **`SocketAddr`** – The client's IP address (inserted by
///   [`ConnectionHandler`](crate::ConnectionHandler)).
/// * **`Arc<Vec<UserRole>>`** – The mapped user roles (inserted by the JWT or
///   mTLS authentication layers via `ConnectionHandler`).
///
/// On the response side it logs the status code and all response headers.
#[derive(Clone)]
pub struct LoggerService<S> {
    /// The next service in the middleware chain.
    inner: S,
    /// Server name label for log output.
    server_name: &'static str,
    /// Optional per-server minimum log level (`None` inherits global filter).
    min_level: Option<LogLevel>,
}

/// A custom future that awaits the inner service's future and logs the response.
///
/// Using a concrete future type (via `pin_project`) avoids the overhead of
/// pinning and boxing for every request.
#[pin_project]
pub struct LoggerFuture<F> {
    #[pin]
    inner: F,
    server_name: &'static str,
    min_level: Option<LogLevel>,
    req_method: Method,
    req_origin: Option<HeaderValue>,
}

impl<F, E> Future for LoggerFuture<F>
where
    F: Future<Output = Result<Response<ServiceRespBody>, E>>,
    E: Debug,
{
    type Output = Result<Response<ServiceRespBody>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();

        let response = std::task::ready!(this.inner.poll(cx));

        match &response {
            Ok(res) => {
                let status = res.status();
                let is_cors_preflight_failed = *this.req_method == hyper::Method::OPTIONS
                    && this.req_origin.is_some()
                    && status == hyper::StatusCode::OK
                    && res
                        .headers()
                        .get(hyper::header::ACCESS_CONTROL_ALLOW_ORIGIN)
                        .is_none();

                if is_cors_preflight_failed && logger_allows(*this.min_level, tracing::Level::WARN) {
                    let origin_str = this
                        .req_origin
                        .as_ref()
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or("unknown");
                    tracing::warn!(
                        "{}: !! CORS Preflight Blocked: Origin '{}' is not allowed",
                        this.server_name,
                        origin_str
                    );
                }

                if status.is_server_error() {
                    if logger_allows(*this.min_level, tracing::Level::ERROR) {
                        let safe_headers = sanitize_headers(res.headers());
                        tracing::error!(
                            "{}: <-- Response: Status {} | Headers: {:?}",
                            this.server_name,
                            status,
                            safe_headers
                        );
                    }
                } else if status.is_client_error() || is_cors_preflight_failed {
                    if logger_allows(*this.min_level, tracing::Level::WARN) {
                        let safe_headers = sanitize_headers(res.headers());
                        tracing::warn!(
                            "{}: <-- Response: Status {} | Headers: {:?}",
                            this.server_name,
                            status,
                            safe_headers
                        );
                    }
                } else if logger_allows(*this.min_level, tracing::Level::INFO) {
                    let safe_headers = sanitize_headers(res.headers());
                    tracing::info!(
                        "{}: <-- Response: Status {} | Headers: {:?}",
                        this.server_name,
                        status,
                        safe_headers
                    );
                }
            }
            Err(err) => {
                if logger_allows(*this.min_level, tracing::Level::ERROR) {
                    tracing::error!("{}: !! Error: {:?}", this.server_name, err);
                }
            }
        }

        Poll::Ready(response)
    }
}

/// Substrings identifying sensitive credential/session parameter and header names redacted from logs (`S-09`).
const SENSITIVE_KEY_SUBSTRINGS: &[&str] = &[
    "token",
    "secret",
    "session",
    "jwt",
    "key",
    "pass",
    "sig",
    "auth",
    "credential",
];

/// Returns `true` if a header or query-parameter name matches any sensitive credential substring.
fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Redacts sensitive response headers (`Set-Cookie`, `Cookie`, `Authorization`, API keys, tokens) from logs.
fn sanitize_headers(headers: &hyper::HeaderMap) -> hyper::HeaderMap {
    let mut sanitized = headers.clone();
    let sensitive_names: Vec<hyper::header::HeaderName> = sanitized
        .keys()
        .filter(|name| {
            *name == hyper::header::SET_COOKIE
                || *name == hyper::header::COOKIE
                || is_sensitive_key(name.as_str())
        })
        .cloned()
        .collect();
    for name in sensitive_names {
        sanitized.insert(name, hyper::header::HeaderValue::from_static("[REDACTED]"));
    }
    sanitized
}

/// Redacts sensitive query parameters from logs via case-insensitive substring matching (`S-09`).
///
/// Returns [`std::borrow::Cow::Borrowed`] when no query parameters require redaction and the
/// URI has no scheme/authority prefix, avoiding per-request heap allocation on clean paths.
///
/// Note: `code` is kept visible strictly on `/auth/confirm` for device onboarding pairing codes,
/// and redacted on all other paths (e.g. OAuth authorization-code callbacks).
pub(crate) fn sanitize_uri(uri: &hyper::Uri) -> std::borrow::Cow<'_, str> {
    let path = uri.path();
    if let Some(query) = uri.query() {
        let needs_redaction = query.split('&').any(|pair| {
            pair.split_once('=').is_some_and(|(k, _)| {
                is_sensitive_key(k) || (k.eq_ignore_ascii_case("code") && path != "/auth/confirm")
            })
        });
        if !needs_redaction && let Some(pq) = uri.path_and_query() {
            return std::borrow::Cow::Borrowed(pq.as_str());
        }

        let mut out = String::with_capacity(path.len() + 1 + query.len());
        out.push_str(path);
        out.push('?');
        for (idx, pair) in query.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            if let Some((k, _)) = pair.split_once('=') {
                let is_oauth_code =
                    k.eq_ignore_ascii_case("code") && path != "/auth/confirm";
                if is_sensitive_key(k) || is_oauth_code {
                    out.push_str(k);
                    out.push_str("=[REDACTED]");
                } else {
                    out.push_str(pair);
                }
            } else {
                out.push_str(pair);
            }
        }
        std::borrow::Cow::Owned(out)
    } else if uri.scheme().is_none()
        && uri.authority().is_none()
        && let Some(pq) = uri.path_and_query()
    {
        std::borrow::Cow::Borrowed(pq.as_str())
    } else {
        std::borrow::Cow::Owned(uri.to_string())
    }
}

impl<S, ReqBody> Service<Request<ReqBody>> for LoggerService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ServiceRespBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Debug + Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response<ServiceRespBody>;
    type Error = S::Error;
    type Future = LoggerFuture<S::Future>;

    /// Delegates back-pressure to the inner service.
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    /// Logs the request details, forwards the request, and logs the response.
    ///
    /// ## Request Logging
    ///
    /// Extracts the client IP and user roles from the request's
    /// [extensions](hyper::Request::extensions) map. Both are injected by
    /// earlier layers (`ConnectionHandler` for the IP and either JWT or mTLS
    /// middleware for the roles).
    ///
    /// ## Response Logging
    ///
    /// Logs the HTTP status code and all response headers, or an error
    /// message if the inner service failed.
    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let server_name = self.server_name;
        let min_level = self.min_level;

        let req_method = req.method().clone();
        let req_origin = req.headers().get(hyper::header::ORIGIN).cloned();

        if logger_allows(min_level, tracing::Level::INFO) {
            let ext = req.extensions();

            let client_ip = ext
                .get::<std::net::SocketAddr>()
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "Unknown IP".to_string());

            let roles_str = if let Some(roles) = ext.get::<Arc<crate::configuration::RoleVec<6>>>()
            {
                format!("{:?}", roles)
            } else if let Some(roles) = ext.get::<Arc<Vec<UserRole>>>() {
                format!("{:?}", roles)
            } else {
                "No Roles".to_string()
            };

            tracing::info!(
                "{}: --> {} {} | IP: {} | Roles: {} ",
                server_name,
                req.method(),
                sanitize_uri(req.uri()),
                client_ip,
                roles_str,
            );
        }

        let fut = self.inner.call(req);

        LoggerFuture {
            inner: fut,
            server_name,
            min_level,
            req_method,
            req_origin,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_headers_redacts_sensitive_tokens() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(hyper::header::CONTENT_TYPE, "application/json".parse().unwrap());
        headers.insert(hyper::header::SET_COOKIE, "admin-jwt=secret123; Path=/; HttpOnly".parse().unwrap());
        headers.insert(hyper::header::AUTHORIZATION, "Bearer topsecret456".parse().unwrap());
        headers.insert(hyper::header::COOKIE, "session_id=789".parse().unwrap());
        headers.insert("x-api-key", "secret-key-xyz".parse().unwrap());
        headers.insert("x-auth-token", "tok-999".parse().unwrap());

        let sanitized = sanitize_headers(&headers);
        assert_eq!(sanitized.get(hyper::header::CONTENT_TYPE).unwrap(), "application/json");
        assert_eq!(sanitized.get(hyper::header::SET_COOKIE).unwrap(), "[REDACTED]");
        assert_eq!(sanitized.get(hyper::header::AUTHORIZATION).unwrap(), "[REDACTED]");
        assert_eq!(sanitized.get(hyper::header::COOKIE).unwrap(), "[REDACTED]");
        assert_eq!(sanitized.get("x-api-key").unwrap(), "[REDACTED]");
        assert_eq!(sanitized.get("x-auth-token").unwrap(), "[REDACTED]");
    }

    #[test]
    fn test_sanitize_uri_redacts_sensitive_query_parameters() {
        let uri: hyper::Uri = "/auth/status?session=abc123456&poll_secret=def789&foo=bar".parse().unwrap();
        let sanitized = sanitize_uri(&uri);
        assert_eq!(sanitized, "/auth/status?session=[REDACTED]&poll_secret=[REDACTED]&foo=bar");

        let plain_uri: hyper::Uri = "/api/products?category=food".parse().unwrap();
        let plain_sanitized = sanitize_uri(&plain_uri);
        assert!(matches!(plain_sanitized, std::borrow::Cow::Borrowed(_)));
        assert_eq!(plain_sanitized, "/api/products?category=food");

        let code_uri: hyper::Uri = "/auth/confirm?session=abc123456&code=891023".parse().unwrap();
        assert_eq!(sanitize_uri(&code_uri), "/auth/confirm?session=[REDACTED]&code=891023");

        let oauth_uri: hyper::Uri = "/oauth/callback?access_token=a1&id_token=b2&refresh_token=c3&API_Key=d4&apikey=e5&key=f6&password=g7&passwd=h8&sig=i9&signature=j0&credentials=k1&code=l2&state=ok".parse().unwrap();
        assert_eq!(
            sanitize_uri(&oauth_uri),
            "/oauth/callback?access_token=[REDACTED]&id_token=[REDACTED]&refresh_token=[REDACTED]&API_Key=[REDACTED]&apikey=[REDACTED]&key=[REDACTED]&password=[REDACTED]&passwd=[REDACTED]&sig=[REDACTED]&signature=[REDACTED]&credentials=[REDACTED]&code=[REDACTED]&state=ok"
        );
    }

    #[tokio::test]
    async fn test_logger_layer_respects_per_server_level_and_global_fallback() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Empty};
        use std::sync::{Arc, Mutex};
        use tower::ServiceExt;

        #[derive(Clone, Default)]
        struct CaptureSubscriber {
            events: Arc<Mutex<Vec<(tracing::Level, String)>>>,
        }

        struct MsgVisitor(String);
        impl tracing::field::Visit for MsgVisitor {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }

        impl tracing::Subscriber for CaptureSubscriber {
            fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                let mut visitor = MsgVisitor(String::new());
                event.record(&mut visitor);
                self.events
                    .lock()
                    .unwrap()
                    .push((*event.metadata().level(), visitor.0));
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let make_svc = |name: &'static str, min_level: Option<LogLevel>| {
            let inner = tower::service_fn(|req: Request<Empty<Bytes>>| async move {
                let status = if req.uri().path() == "/not-found" {
                    hyper::StatusCode::NOT_FOUND
                } else {
                    hyper::StatusCode::OK
                };
                let body = Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed();
                let mut resp = Response::new(body);
                *resp.status_mut() = status;
                Ok::<_, std::convert::Infallible>(resp)
            });
            LoggerLayer::with_level(name, min_level).layer(inner)
        };

        let collector = CaptureSubscriber::default();
        let events = Arc::clone(&collector.events);
        let dispatch = tracing::Dispatch::new(collector);

        let rt = tokio::runtime::Handle::current();
        let _guard = tracing::dispatcher::set_default(&dispatch);

        // 1. Server with min_level = Some(Warn): 200 OK produces zero logs; 404 produces WARN.
        let warn_ok_fut = make_svc("nc_warn", Some(LogLevel::Warn))
            .oneshot(Request::get("/ok").body(Empty::<Bytes>::new()).unwrap());
        let warn_404_fut = make_svc("nc_warn", Some(LogLevel::Warn))
            .oneshot(Request::get("/not-found").body(Empty::<Bytes>::new()).unwrap());

        // 2. Server with min_level = None: inherits global and logs INFO for 200 OK.
        let global_ok_fut = make_svc("global_srv", None)
            .oneshot(Request::get("/ok").body(Empty::<Bytes>::new()).unwrap());

        // Run inside dispatcher scope cleanly via tracing::subscriber::with_default on sync handle?
        // Note: `set_default` returns a `DefaultGuard` bound to the current thread, and we drive
        // immediately on this single-threaded current_thread tokio test runtime.
        drop(rt);
        warn_ok_fut.await.unwrap();
        warn_404_fut.await.unwrap();
        global_ok_fut.await.unwrap();

        let captured = events.lock().unwrap();
        let nc_msgs: Vec<_> = captured
            .iter()
            .filter(|(_, m)| m.contains("nc_warn:"))
            .collect();
        assert_eq!(nc_msgs.len(), 1, "expected only 404 WARN for nc_warn, got {nc_msgs:?}");
        assert_eq!(nc_msgs[0].0, tracing::Level::WARN);
        assert!(nc_msgs[0].1.contains("404"));

        let global_msgs: Vec<_> = captured
            .iter()
            .filter(|(_, m)| m.contains("global_srv:"))
            .collect();
        assert_eq!(global_msgs.len(), 2, "expected entry + response INFO for global_srv, got {global_msgs:?}");
        assert!(global_msgs.iter().all(|(lvl, _)| *lvl == tracing::Level::INFO));
    }
}
