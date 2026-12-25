//! Pre-parsed HTTP security headers middleware (`CSP`, `HSTS`, `X-Content-Type-Options`,
//! `X-Frame-Options`, `Referrer-Policy` with optional `preserve_upstream`), W3C
//! `traceparent` validation/synthesis, and gRPC content-type classification.

use http::HeaderMap;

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

/// Configuration for the HTTP security-headers middleware.
///
/// Empty or whitespace-only values disable injection of that header. Invalid header values
/// (e.g. containing CR/LF characters) are skipped safely at layer construction time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct SecurityHeadersConfig {
    /// Value for `Content-Security-Policy`.
    #[cfg_attr(feature = "serde", serde(default = "default_content_security_policy"))]
    pub content_security_policy: String,
    /// Value for `Strict-Transport-Security`.
    #[cfg_attr(feature = "serde", serde(default = "default_strict_transport_security"))]
    pub strict_transport_security: String,
    /// Value for `X-Content-Type-Options`.
    #[cfg_attr(feature = "serde", serde(default = "default_x_content_type_options"))]
    pub x_content_type_options: String,
    /// Value for `X-Frame-Options`.
    #[cfg_attr(feature = "serde", serde(default = "default_x_frame_options"))]
    pub x_frame_options: String,
    /// Value for `Referrer-Policy`.
    #[cfg_attr(feature = "serde", serde(default = "default_referrer_policy"))]
    pub referrer_policy: String,
    /// When `true`, security headers already supplied by the upstream response (such as dynamic
    /// per-request nonce `Content-Security-Policy` or `X-Frame-Options: SAMEORIGIN`) are preserved,
    /// while any missing headers — and all gateway-generated error responses — still receive the
    /// configured defaults. Defaults to `false`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub preserve_upstream: bool,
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

/// Checks whether `value` matches the W3C TraceContext `traceparent` wire format:
/// `<2-hex-version>-<32-hex-trace-id>-<16-hex-span-id>-<2-hex-flags>` with non-`ff`
/// version and non-zero trace/span IDs.
pub fn is_valid_w3c_traceparent(value: &str) -> bool {
    let mut parts = value.split('-');
    let (Some(version), Some(trace_id), Some(span_id), Some(flags), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };

    let is_lower_hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let all_zero = |s: &str| s.bytes().all(|b| b == b'0');

    version.len() == 2
        && is_lower_hex(version)
        && version != "ff"
        && trace_id.len() == 32
        && is_lower_hex(trace_id)
        && !all_zero(trace_id)
        && span_id.len() == 16
        && is_lower_hex(span_id)
        && !all_zero(span_id)
        && flags.len() == 2
        && is_lower_hex(flags)
}

/// Extracts an existing valid W3C `traceparent` value from `headers`, checking
/// `traceparent` first and falling back to a W3C-formatted `x-trace-id` header.
pub fn extract_valid_traceparent(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("traceparent")
        .and_then(|h| h.to_str().ok())
        .filter(|s| is_valid_w3c_traceparent(s))
        .or_else(|| {
            headers
                .get("x-trace-id")
                .and_then(|h| h.to_str().ok())
                .filter(|s| is_valid_w3c_traceparent(s))
        })
}

/// Returns `true` if `content_type` designates a native gRPC-over-HTTP/2 stream
/// (`application/grpc` or `application/grpc+<subtype>`, ignoring optional `; params`).
#[inline]
pub fn is_grpc_content_type(content_type: &str) -> bool {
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

#[cfg(feature = "tower")]
mod tower_layers {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use http::header::{
        CONTENT_SECURITY_POLICY, HeaderName, HeaderValue, REFERRER_POLICY,
        STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
    };
    use http::{HeaderMap, Request, Response};
    use pin_project::pin_project;
    use tower::{Layer, Service};
    use tracing::{Instrument, info_span};
    use uuid::Uuid;

    use super::{SecurityHeadersConfig, extract_valid_traceparent};

    /// Pre-parsed [`HeaderValue`]s built once at [`SecurityHeadersLayer::new`] time so
    /// the request hot path performs a single `Arc::clone` instead of re-parsing headers
    /// on every response.
    #[derive(Debug)]
    struct PrecomputedSecurityHeaders {
        csp: Option<HeaderValue>,
        hsts: Option<HeaderValue>,
        x_content_type_options: Option<HeaderValue>,
        x_frame_options: Option<HeaderValue>,
        referrer_policy: Option<HeaderValue>,
        preserve_upstream: bool,
    }

    fn parse_header_value(name: &'static str, raw: &str) -> Option<HeaderValue> {
        if raw.trim().is_empty() {
            return None;
        }
        match HeaderValue::from_str(raw) {
            Ok(val) => Some(val),
            Err(e) => {
                tracing::warn!(
                    header = name,
                    error = %e,
                    "Ignoring invalid SecurityHeaders value"
                );
                None
            }
        }
    }

    impl PrecomputedSecurityHeaders {
        fn from_config(config: &SecurityHeadersConfig) -> Self {
            Self {
                csp: parse_header_value(
                    "content-security-policy",
                    &config.content_security_policy,
                ),
                hsts: parse_header_value(
                    "strict-transport-security",
                    &config.strict_transport_security,
                ),
                x_content_type_options: parse_header_value(
                    "x-content-type-options",
                    &config.x_content_type_options,
                ),
                x_frame_options: parse_header_value("x-frame-options", &config.x_frame_options),
                referrer_policy: parse_header_value("referrer-policy", &config.referrer_policy),
                preserve_upstream: config.preserve_upstream,
            }
        }

        fn apply(&self, headers: &mut HeaderMap) {
            let pairs: [(HeaderName, &Option<HeaderValue>); 5] = [
                (CONTENT_SECURITY_POLICY, &self.csp),
                (STRICT_TRANSPORT_SECURITY, &self.hsts),
                (X_CONTENT_TYPE_OPTIONS, &self.x_content_type_options),
                (X_FRAME_OPTIONS, &self.x_frame_options),
                (REFERRER_POLICY, &self.referrer_policy),
            ];
            for (name, val) in pairs {
                if let Some(hv) = val {
                    if self.preserve_upstream {
                        headers.entry(name).or_insert_with(|| hv.clone());
                    } else {
                        headers.insert(name, hv.clone());
                    }
                }
            }
        }
    }

    /// Tower [`Layer`] that injects pre-parsed security headers into every HTTP response.
    #[derive(Clone, Debug)]
    pub struct SecurityHeadersLayer {
        headers: Arc<PrecomputedSecurityHeaders>,
    }

    impl SecurityHeadersLayer {
        /// Creates a new [`SecurityHeadersLayer`], pre-parsing all header values once.
        pub fn new(config: SecurityHeadersConfig) -> Self {
            Self {
                headers: Arc::new(PrecomputedSecurityHeaders::from_config(&config)),
            }
        }
    }

    impl<S> Layer<S> for SecurityHeadersLayer {
        type Service = SecurityHeadersService<S>;

        fn layer(&self, inner: S) -> Self::Service {
            SecurityHeadersService {
                inner,
                headers: Arc::clone(&self.headers),
            }
        }
    }

    /// Tower [`Service`] produced by [`SecurityHeadersLayer`].
    #[derive(Clone, Debug)]
    pub struct SecurityHeadersService<S> {
        inner: S,
        headers: Arc<PrecomputedSecurityHeaders>,
    }

    impl<S> SecurityHeadersService<S> {
        /// Returns `true` if `self` and `other` share the same pre-parsed header allocation.
        pub fn shares_precomputed_headers(&self, other: &Self) -> bool {
            Arc::ptr_eq(&self.headers, &other.headers)
        }
    }

    /// Zero-allocation future returned by [`SecurityHeadersService`].
    #[pin_project]
    pub struct SecurityHeadersFuture<F> {
        #[pin]
        inner: F,
        headers: Arc<PrecomputedSecurityHeaders>,
    }

    impl<F, B, E> Future for SecurityHeadersFuture<F>
    where
        F: Future<Output = Result<Response<B>, E>>,
    {
        type Output = Result<Response<B>, E>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.project();
            let mut response = std::task::ready!(this.inner.poll(cx))?;
            this.headers.apply(response.headers_mut());
            Poll::Ready(Ok(response))
        }
    }

    impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for SecurityHeadersService<S>
    where
        S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
        S::Future: Send + 'static,
        ReqBody: Send + 'static,
        ResBody: Send + 'static,
    {
        type Response = S::Response;
        type Error = S::Error;
        type Future = SecurityHeadersFuture<S::Future>;

        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            self.inner.poll_ready(cx)
        }

        fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
            let fut = self.inner.call(req);
            SecurityHeadersFuture {
                inner: fut,
                headers: Arc::clone(&self.headers),
            }
        }
    }

    /// Generates a fresh W3C TraceContext `traceparent` string using random UUID v4 values:
    /// `00-<32-hex-trace-id>-<16-hex-span-id>-01`.
    pub fn generate_w3c_traceparent() -> String {
        let mut trace_buf = [0u8; 32];
        let mut span_buf = [0u8; 32];
        let trace = Uuid::new_v4().simple().encode_lower(&mut trace_buf);
        let span_full = Uuid::new_v4().simple().encode_lower(&mut span_buf);
        let mut out = String::with_capacity(55);
        out.push_str("00-");
        out.push_str(trace);
        out.push('-');
        out.push_str(&span_full[..16]);
        out.push_str("-01");
        out
    }

    /// Standalone Tower [`Layer`] that validates or generates a W3C `traceparent` header,
    /// stores it in request extensions (`String`), mirrors `traceparent` / `x-trace-id`
    /// headers if absent, and instruments the request future with a `tracing::Span`.
    #[derive(Clone, Default, Debug)]
    pub struct TraceIdLayer;

    impl TraceIdLayer {
        /// Creates a new [`TraceIdLayer`].
        pub fn new() -> Self {
            Self
        }
    }

    impl<S> Layer<S> for TraceIdLayer {
        type Service = TraceIdService<S>;

        fn layer(&self, inner: S) -> Self::Service {
            TraceIdService { inner }
        }
    }

    /// Tower [`Service`] produced by [`TraceIdLayer`].
    #[derive(Clone, Debug)]
    pub struct TraceIdService<S> {
        inner: S,
    }

    impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for TraceIdService<S>
    where
        S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
        S::Future: Send + 'static,
        S::Error: Send + 'static,
        ReqBody: Send + 'static,
    {
        type Response = Response<ResBody>;
        type Error = S::Error;
        type Future = tracing::instrument::Instrumented<S::Future>;

        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            self.inner.poll_ready(cx)
        }

        fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
            let trace_id = extract_valid_traceparent(req.headers())
                .map(str::to_string)
                .unwrap_or_else(generate_w3c_traceparent);

            req.extensions_mut().insert(trace_id.clone());

            let has_valid_traceparent = req
                .headers()
                .get("traceparent")
                .and_then(|v| v.to_str().ok())
                .is_some_and(super::is_valid_w3c_traceparent);
            if !has_valid_traceparent
                && let Ok(value) = HeaderValue::from_str(&trace_id)
            {
                req.headers_mut().insert("traceparent", value);
            }
            if !req.headers().contains_key("x-trace-id")
                && let Ok(value) = HeaderValue::from_str(&trace_id)
            {
                req.headers_mut().insert("x-trace-id", value);
            }

            let span = info_span!("trace_id", traceparent = %trace_id);
            let fut = {
                let _guard = span.enter();
                self.inner.call(req)
            };
            fut.instrument(span)
        }
    }
}

#[cfg(feature = "tower")]
pub use tower_layers::{
    SecurityHeadersFuture, SecurityHeadersLayer, SecurityHeadersService, TraceIdLayer,
    TraceIdService, generate_w3c_traceparent,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_w3c_traceparent_and_grpc_content_type_helpers() {
        assert!(is_valid_w3c_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        ));
        assert!(!is_valid_w3c_traceparent(
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        ));
        assert!(!is_valid_w3c_traceparent(
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
        ));
        assert!(!is_valid_w3c_traceparent("custom-id"));

        assert!(is_grpc_content_type("application/grpc"));
        assert!(is_grpc_content_type("application/grpc+proto; charset=utf-8"));
        assert!(!is_grpc_content_type("application/grpc-web-text"));
        assert!(!is_grpc_content_type("application/json"));
    }

    #[cfg(feature = "tower")]
    #[tokio::test]
    async fn test_security_headers_and_trace_id_layers() {
        use bytes::Bytes;
        use http::{HeaderValue, Request, Response, header};
        use http_body_util::Full;
        use tower::{Layer, ServiceExt, service_fn};

        let cfg = SecurityHeadersConfig {
            preserve_upstream: true,
            x_frame_options: "DENY\r\ninjected: 1".to_string(),
            ..Default::default()
        };
        let sec_svc = SecurityHeadersLayer::new(cfg).layer(service_fn(|_req: Request<Full<Bytes>>| async {
            let mut resp = Response::new(Full::new(Bytes::from_static(b"ok")));
            resp.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'self'; script-src 'self' 'nonce-abc123'"),
            );
            Ok::<_, std::convert::Infallible>(resp)
        }));
        let sec_svc_clone = sec_svc.clone();
        assert!(sec_svc.shares_precomputed_headers(&sec_svc_clone));
        let resp = sec_svc.oneshot(Request::new(Full::new(Bytes::new()))).await.unwrap();
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'self'; script-src 'self' 'nonce-abc123'"
        );
        assert!(
            resp.headers().get(header::X_FRAME_OPTIONS).is_none(),
            "invalid X-Frame-Options containing CR/LF must be ignored"
        );
        assert_eq!(resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        assert!(resp.headers().get(header::STRICT_TRANSPORT_SECURITY).is_some());
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "strict-origin-when-cross-origin"
        );

        let trace_svc = TraceIdLayer::new().layer(service_fn(|req: Request<Full<Bytes>>| async move {
            let ext = req.extensions().get::<String>().cloned().unwrap();
            assert!(is_valid_w3c_traceparent(&ext));
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(ext))))
        }));
        let t_resp = trace_svc.oneshot(Request::new(Full::new(Bytes::new()))).await.unwrap();
        assert_eq!(t_resp.status(), http::StatusCode::OK);

        // Malformed incoming `traceparent` must be overwritten with the synthesized valid header.
        let overwrite_svc = TraceIdLayer::new().layer(service_fn(|req: Request<Full<Bytes>>| async move {
            let ext = req.extensions().get::<String>().cloned().unwrap();
            let hdr = req
                .headers()
                .get("traceparent")
                .and_then(|v| v.to_str().ok())
                .unwrap()
                .to_string();
            assert!(is_valid_w3c_traceparent(&ext));
            assert_eq!(hdr, ext);
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(hdr))))
        }));
        let bad_req = Request::builder()
            .header("traceparent", "invalid-header")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let o_resp = overwrite_svc.oneshot(bad_req).await.unwrap();
        assert_eq!(o_resp.status(), http::StatusCode::OK);
    }
}
