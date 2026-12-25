//! Strict RFC 3986 path canonicalization and directory-traversal protection.
//!
//! Enforces fail-closed invariants against path traversal, WAF/inspection bypasses,
//! route confusion, and RBAC bypasses:
//! - Rejects raw/encoded null bytes (`\0`, `%00`), encoded slashes (`%2f` / `%2F`),
//!   backslashes (`\`, `%5c`), semicolon matrix parameters (`;`, `%3b`), double encoding,
//!   malformed `%` escapes, and any `..` segment (including encoded forms like `%2e%2e`).
//! - Collapses repeated slashes (`//` -> `/`), strips `/./` and trailing `/.`, decodes
//!   RFC 3986 unreserved ASCII characters (`ALPHA`, `DIGIT`, `-`, `.`, `_`, `~`), and
//!   preserves multi-byte UTF-8 safely.
//! - Zero heap allocation (`Cow::Borrowed`) on already-clean normalized paths.

use std::borrow::Cow;

use http::Uri;

/// Specific errors that can occur during path sanitization and canonicalization.
#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum PathSanitizeError {
    /// Path contains a raw or percent-encoded null byte.
    #[error("Path contains illegal null byte")]
    IllegalNullByte,

    /// Path contains an encoded forward slash (`%2f` or `%2F`).
    #[error("Path contains illegal encoded slash (%2f)")]
    IllegalEncodedSlash,

    /// Path contains a raw or encoded backslash (`\` or `%5c`).
    #[error("Path contains illegal backslash")]
    IllegalBackslash,

    /// Path contains a directory traversal attempt (`..` segment).
    #[error("Path traversal attempt detected (..)")]
    PathTraversal,

    /// Path contains invalid percent-encoding (e.g. malformed `%` sequence or invalid UTF-8).
    #[error("Path contains invalid percent-encoding")]
    InvalidEncoding,

    /// Path contains suspicious nested or double percent-encoding (`%252e`, `%252f`, etc.).
    #[error("Path contains suspicious double-encoding")]
    DoubleEncoding,

    /// Path does not start with `/`.
    #[error("Path must start with '/'")]
    InvalidPath,

    /// Path contains a semicolon matrix parameter (`;` or `%3b`).
    #[error("Path contains illegal semicolon matrix parameter (;)")]
    IllegalSemicolon,

    /// Internal error constructing the canonical [`Uri`].
    #[error("Internal URI formatting error: {0}")]
    UriFormatError(String),
}

/// Searches `haystack` for an ASCII slice matching `needle_lower` case-insensitively
/// without allocating a lowercased `String`.
#[inline]
fn contains_ascii_ignore_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

/// Sanitizes and canonicalizes a raw URI path according to RFC 3986 and strict gateway rules,
/// returning `Cow::Borrowed` without any heap allocation on clean normalized paths.
///
/// # Errors
///
/// Returns a [`PathSanitizeError`] if traversal, illegal characters, or invalid encodings are detected.
pub fn sanitize_and_normalize_path_cow(raw_path: &str) -> Result<Cow<'_, str>, PathSanitizeError> {
    if raw_path.is_empty() {
        return Ok(Cow::Borrowed("/"));
    }

    if !raw_path.starts_with('/') {
        return Err(PathSanitizeError::InvalidPath);
    }

    let bytes = raw_path.as_bytes();
    // 1. Single-pass scan for illegal characters, percent encodings, dot segments, or empty slashes.
    let mut has_percent = false;
    let mut needs_normalization = false;
    let mut prev_slash = false;
    for &b in bytes {
        match b {
            b'\0' => return Err(PathSanitizeError::IllegalNullByte),
            b'\\' => return Err(PathSanitizeError::IllegalBackslash),
            b';' => return Err(PathSanitizeError::IllegalSemicolon),
            b'%' => {
                has_percent = true;
                needs_normalization = true;
            }
            b'.' => {
                needs_normalization = true;
            }
            b'/' if prev_slash => {
                needs_normalization = true;
            }
            _ => {}
        }
        prev_slash = b == b'/';
    }

    if !needs_normalization {
        return Ok(Cow::Borrowed(raw_path));
    }

    // 2. Zero-allocation case-insensitive checks for forbidden encodings when '%' is present.
    if has_percent {
        if contains_ascii_ignore_case(bytes, b"%00") {
            return Err(PathSanitizeError::IllegalNullByte);
        }
        if contains_ascii_ignore_case(bytes, b"%2f") {
            return Err(PathSanitizeError::IllegalEncodedSlash);
        }
        if contains_ascii_ignore_case(bytes, b"%5c") {
            return Err(PathSanitizeError::IllegalBackslash);
        }
        if contains_ascii_ignore_case(bytes, b"%3b") {
            return Err(PathSanitizeError::IllegalSemicolon);
        }
        if contains_ascii_ignore_case(bytes, b"%252e")
            || contains_ascii_ignore_case(bytes, b"%252f")
            || contains_ascii_ignore_case(bytes, b"%2500")
            || contains_ascii_ignore_case(bytes, b"%255c")
            || contains_ascii_ignore_case(bytes, b"%253b")
        {
            return Err(PathSanitizeError::DoubleEncoding);
        }

        // 3. Verify that all '%' signs are valid two-digit hex sequences.
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len()
                    || !bytes[i + 1].is_ascii_hexdigit()
                    || !bytes[i + 2].is_ascii_hexdigit()
                {
                    return Err(PathSanitizeError::InvalidEncoding);
                }
                i += 3;
            } else {
                i += 1;
            }
        }
    }

    // 4. Determine trailing slash intent.
    let has_trailing_slash =
        raw_path.len() > 1 && (raw_path.ends_with('/') || raw_path.ends_with("/."));

    // 5. Split by '/' and normalize each segment.
    let mut normalized_segments: Vec<String> = Vec::new();

    for raw_segment in raw_path.split('/') {
        if raw_segment.is_empty() {
            continue;
        }

        let normalized_seg = normalize_segment(raw_segment)?;

        if normalized_seg.is_empty() || normalized_seg == "." {
            continue;
        }

        if normalized_seg == ".." {
            return Err(PathSanitizeError::PathTraversal);
        }

        normalized_segments.push(normalized_seg);
    }

    if normalized_segments.is_empty() {
        return Ok(Cow::Borrowed("/"));
    }

    let mut result = String::with_capacity(raw_path.len());
    for seg in &normalized_segments {
        result.push('/');
        result.push_str(seg);
    }
    if has_trailing_slash {
        result.push('/');
    }

    Ok(Cow::Owned(result))
}

/// Owned convenience wrapper around [`sanitize_and_normalize_path_cow`].
///
/// # Errors
///
/// Returns a [`PathSanitizeError`] if traversal, illegal characters, or invalid encodings are detected.
pub fn sanitize_and_normalize_path(raw_path: &str) -> Result<String, PathSanitizeError> {
    sanitize_and_normalize_path_cow(raw_path).map(Cow::into_owned)
}

/// Normalizes a single path segment by decoding unreserved ASCII characters
/// per RFC 3986 §2.3 and normalizing uppercase hex escapes for remaining percent-encodings.
fn normalize_segment(seg: &str) -> Result<String, PathSanitizeError> {
    let bytes = seg.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(seg.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err(PathSanitizeError::InvalidEncoding);
            };
            let hex_val = (hex_digit_to_val(h1)? << 4) | hex_digit_to_val(h2)?;

            if is_unreserved(hex_val) {
                out.push(hex_val);
            } else {
                out.push(b'%');
                out.push(h1.to_ascii_uppercase());
                out.push(h2.to_ascii_uppercase());
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8(out).map_err(|_| PathSanitizeError::InvalidEncoding)
}

#[inline]
fn hex_digit_to_val(b: u8) -> Result<u8, PathSanitizeError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PathSanitizeError::InvalidEncoding),
    }
}

#[inline]
fn is_unreserved(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~')
}

/// Sanitizes the path component of an [`http::Uri`], preserving query parameters and
/// avoiding reallocation when the path is already canonical.
///
/// # Errors
///
/// Returns [`PathSanitizeError`] if the path is invalid or cannot be reformatted into a valid URI.
pub fn sanitize_and_normalize_uri(uri: &Uri) -> Result<Uri, PathSanitizeError> {
    let raw_path = uri.path();
    let canonical_path = sanitize_and_normalize_path_cow(raw_path)?;

    if matches!(canonical_path, Cow::Borrowed(_)) && !raw_path.is_empty() {
        return Ok(uri.clone());
    }

    let query = uri.query();
    let new_pq_str = match query {
        Some(q) => format!("{canonical_path}?{q}"),
        None => canonical_path.into_owned(),
    };

    let pq = new_pq_str
        .parse::<http::uri::PathAndQuery>()
        .map_err(|e| PathSanitizeError::UriFormatError(e.to_string()))?;

    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(pq);

    Uri::from_parts(parts).map_err(|e| PathSanitizeError::UriFormatError(e.to_string()))
}

#[cfg(feature = "tower")]
mod tower_layer {
    use std::fmt;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use http::{HeaderValue, Request, Response, StatusCode, header};
    use http_body::Body;
    use http_body_util::Full;
    use pin_project::pin_project;
    use tower::{Layer, Service};

    use super::sanitize_and_normalize_uri;
    use crate::ShieldRespBody;
    use crate::observer::ShieldObserver;

    /// Tower [`Layer`] validating and canonicalizing incoming HTTP request URIs.
    ///
    /// Clean paths are forwarded with their canonicalized URI written back into the
    /// request; illegal or traversal paths are rejected immediately with `400 Bad Request`.
    #[derive(Clone)]
    pub struct PathSanitizerLayer {
        label: Arc<str>,
        observer: Option<Arc<dyn ShieldObserver>>,
    }

    impl fmt::Debug for PathSanitizerLayer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("PathSanitizerLayer")
                .field("label", &self.label)
                .finish()
        }
    }

    impl Default for PathSanitizerLayer {
        fn default() -> Self {
            Self::new()
        }
    }

    impl PathSanitizerLayer {
        /// Creates a new [`PathSanitizerLayer`].
        pub fn new() -> Self {
            Self {
                label: Arc::from("path-sanitizer"),
                observer: None,
            }
        }

        /// Sets the context label emitted in security warning logs.
        pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
            self.label = label.into();
            self
        }

        /// Attaches an optional [`ShieldObserver`] invoked on blocked paths.
        pub fn with_observer(mut self, observer: Arc<dyn ShieldObserver>) -> Self {
            self.observer = Some(observer);
            self
        }
    }

    impl<S> Layer<S> for PathSanitizerLayer {
        type Service = PathSanitizerService<S>;

        fn layer(&self, inner: S) -> Self::Service {
            PathSanitizerService {
                inner,
                label: Arc::clone(&self.label),
                observer: self.observer.clone(),
            }
        }
    }

    /// Tower [`Service`] produced by [`PathSanitizerLayer`].
    #[derive(Clone)]
    pub struct PathSanitizerService<S> {
        inner: S,
        label: Arc<str>,
        observer: Option<Arc<dyn ShieldObserver>>,
    }

    /// Zero-allocation future returned by [`PathSanitizerService`].
    #[pin_project(project = PathSanitizerFutureProj)]
    pub enum PathSanitizerFuture<F, RespBody> {
        /// Request path was valid and delegated to the inner service.
        Allowed {
            /// Inner service future.
            #[pin]
            inner: F,
        },
        /// Request path failed validation and short-circuited with `400 Bad Request`.
        Blocked {
            /// Ready `400 Bad Request` response.
            response: Option<Response<ShieldRespBody<RespBody>>>,
        },
    }

    impl<F, RespBody, E> Future for PathSanitizerFuture<F, RespBody>
    where
        F: Future<Output = Result<Response<RespBody>, E>>,
    {
        type Output = Result<Response<ShieldRespBody<RespBody>>, E>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            match self.project() {
                PathSanitizerFutureProj::Allowed { inner } => match inner.poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(resp)) => Poll::Ready(Ok(resp.map(ShieldRespBody::Allowed))),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                },
                PathSanitizerFutureProj::Blocked { response } => {
                    let resp = response.take().unwrap_or_else(|| {
                        build_bad_request_response("Path sanitizer response already consumed")
                    });
                    Poll::Ready(Ok(resp))
                }
            }
        }
    }

    impl<S, ReqBody, RespBody> Service<Request<ReqBody>> for PathSanitizerService<S>
    where
        S: Service<Request<ReqBody>, Response = Response<RespBody>> + Clone + Send + 'static,
        S::Future: Send + 'static,
        S::Error: Send + 'static,
        ReqBody: Send + 'static,
        RespBody: Body<Data = Bytes> + Send + 'static,
    {
        type Response = Response<ShieldRespBody<RespBody>>;
        type Error = S::Error;
        type Future = PathSanitizerFuture<S::Future, RespBody>;

        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            self.inner.poll_ready(cx)
        }

        fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
            match sanitize_and_normalize_uri(req.uri()) {
                Ok(clean_uri) => {
                    *req.uri_mut() = clean_uri;
                    PathSanitizerFuture::Allowed {
                        inner: self.inner.call(req),
                    }
                }
                Err(e) => {
                    if let Some(obs) = &self.observer {
                        obs.on_blocked_path(&e);
                    }
                    tracing::warn!(
                        target: "security",
                        label = %self.label,
                        error = %e,
                        path = %req.uri().path(),
                        "Blocked request with 400 Bad Request due to path sanitization"
                    );
                    PathSanitizerFuture::Blocked {
                        response: Some(build_bad_request_response(&e.to_string())),
                    }
                }
            }
        }
    }

    fn build_bad_request_response<RespBody>(msg: &str) -> Response<ShieldRespBody<RespBody>> {
        let mut resp = Response::new(ShieldRespBody::Rejected(Full::new(Bytes::from(format!(
            "Bad Request: {msg}\n"
        )))));
        *resp.status_mut() = StatusCode::BAD_REQUEST;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        resp
    }
}

#[cfg(feature = "tower")]
pub use tower_layer::{PathSanitizerFuture, PathSanitizerLayer, PathSanitizerService};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_paths_borrow_without_allocation_and_normalize_variants() {
        assert!(matches!(
            sanitize_and_normalize_path_cow("/api/v1/users"),
            Ok(Cow::Borrowed("/api/v1/users"))
        ));
        assert_eq!(
            sanitize_and_normalize_path("//api/./v1/%41%42/").unwrap(),
            "/api/v1/AB/"
        );
        assert_eq!(
            sanitize_and_normalize_path("/api/search/hello%20world").unwrap(),
            "/api/search/hello%20world"
        );
        assert_eq!(normalize_segment("café-%7e"), Ok("café-~".to_string()));
        assert_eq!(normalize_segment("%"), Err(PathSanitizeError::InvalidEncoding));
    }

    #[test]
    fn test_attack_vectors_fail_closed() {
        assert_eq!(
            sanitize_and_normalize_path("/public/../admin").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/%2e%2e/admin").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/public%2fadmin").unwrap_err(),
            PathSanitizeError::IllegalEncodedSlash
        );
        assert_eq!(
            sanitize_and_normalize_path("/public%00admin").unwrap_err(),
            PathSanitizeError::IllegalNullByte
        );
        assert_eq!(
            sanitize_and_normalize_path("/public\\admin").unwrap_err(),
            PathSanitizeError::IllegalBackslash
        );
        assert_eq!(
            sanitize_and_normalize_path("/api/Admin;jsessionid=1").unwrap_err(),
            PathSanitizeError::IllegalSemicolon
        );
        assert_eq!(
            sanitize_and_normalize_path("/api/Admin%3bv=1").unwrap_err(),
            PathSanitizeError::IllegalSemicolon
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/%252e%252e/admin").unwrap_err(),
            PathSanitizeError::DoubleEncoding
        );
    }

    #[test]
    fn test_sanitize_uri_preserves_query() {
        let uri: Uri = "/api//users?sort=desc&limit=10".parse().unwrap();
        let cleaned = sanitize_and_normalize_uri(&uri).unwrap();
        assert_eq!(cleaned.to_string(), "/api/users?sort=desc&limit=10");
    }

    #[cfg(feature = "tower")]
    #[tokio::test]
    async fn test_path_sanitizer_tower_layer_and_observer() {
        use bytes::Bytes;
        use http::{Request, Response, StatusCode};
        use http_body_util::{BodyExt, Full};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::{Layer, ServiceExt, service_fn};

        struct CountingObs(AtomicUsize);
        impl crate::ShieldObserver for CountingObs {
            fn on_blocked_path(&self, _err: &PathSanitizeError) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let obs = Arc::new(CountingObs(AtomicUsize::new(0)));
        let inner = service_fn(|req: Request<Full<Bytes>>| async move {
            let path = req.uri().path().to_string();
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(path))))
        });

        let svc = PathSanitizerLayer::new()
            .with_label("test")
            .with_observer(obs.clone())
            .layer(inner);

        let ok_resp = svc
            .clone()
            .oneshot(Request::builder().uri("//api///v1").body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let body = ok_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"/api/v1");

        let bad_resp = svc
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/public/%2e%2e/secret")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(obs.0.load(Ordering::Relaxed), 1);

        assert_eq!(
            sanitize_and_normalize_path("/admin%253bjsessionid=1"),
            Err(PathSanitizeError::DoubleEncoding)
        );
    }
}
