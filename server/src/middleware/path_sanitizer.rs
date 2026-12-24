//! # Path Sanitizer & Normalization Middleware (RFC 3986)
//!
//! Backed by [`praeco_shield::path`] with [`ServerMetrics`](crate::configuration::ServerMetrics)
//! integration via [`praeco_shield::ShieldObserver`].

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use http_body_util::BodyExt;
use hyper::{Request, Response};
use pin_project::pin_project;
use tower::{Layer, Service};

use crate::ServiceRespBody;

pub use praeco_shield::{
    PathSanitizeError, sanitize_and_normalize_path, sanitize_and_normalize_path_cow,
    sanitize_and_normalize_uri,
};

struct ServerPathObserver(&'static str);

impl praeco_shield::ShieldObserver for ServerPathObserver {
    fn on_blocked_path(&self, _err: &PathSanitizeError) {
        crate::configuration::ServerMetrics::inc_blocked_path_sanitizer(self.0);
    }
}

/// A Tower [`Layer`] that validates and canonicalizes request paths.
#[derive(Clone)]
pub struct PathSanitizerLayer {
    inner: praeco_shield::PathSanitizerLayer,
}

impl PathSanitizerLayer {
    /// Creates a new `PathSanitizerLayer` with the associated server label.
    pub fn new(server_name: &'static str) -> Self {
        Self {
            inner: praeco_shield::PathSanitizerLayer::new()
                .with_label(server_name)
                .with_observer(Arc::new(ServerPathObserver(server_name))),
        }
    }
}

impl<S> Layer<S> for PathSanitizerLayer {
    type Service = PathSanitizerService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PathSanitizerService {
            inner: self.inner.layer(inner),
        }
    }
}

/// Service that enforces path sanitization and canonicalization.
#[derive(Clone)]
pub struct PathSanitizerService<S> {
    inner: praeco_shield::PathSanitizerService<S>,
}

#[pin_project]
pub struct PathSanitizerFuture<F> {
    #[pin]
    inner: praeco_shield::PathSanitizerFuture<F, ServiceRespBody>,
}

impl<F, E> Future for PathSanitizerFuture<F>
where
    F: Future<Output = Result<Response<ServiceRespBody>, E>>,
{
    type Output = Result<Response<ServiceRespBody>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project().inner.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(resp)) => Poll::Ready(Ok(resp.map(|body| body.boxed()))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
}

impl<S, ReqBody> Service<Request<ReqBody>> for PathSanitizerService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ServiceRespBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response<ServiceRespBody>;
    type Error = S::Error;
    type Future = PathSanitizerFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        PathSanitizerFuture {
            inner: self.inner.call(req),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SrvError;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{StatusCode, Uri};

    #[test]
    fn test_valid_paths_preserved() {
        assert_eq!(sanitize_and_normalize_path("/").unwrap(), "/");
        assert_eq!(sanitize_and_normalize_path("/api/v1/users").unwrap(), "/api/v1/users");
        assert_eq!(sanitize_and_normalize_path("/api/v1/users/").unwrap(), "/api/v1/users/");
    }

    #[test]
    fn test_multiple_slashes_collapsed() {
        assert_eq!(sanitize_and_normalize_path("//").unwrap(), "/");
        assert_eq!(sanitize_and_normalize_path("///").unwrap(), "/");
        assert_eq!(sanitize_and_normalize_path("/api//users").unwrap(), "/api/users");
        assert_eq!(sanitize_and_normalize_path("//api///v1////users//").unwrap(), "/api/v1/users/");
    }

    #[test]
    fn test_current_directory_segments_removed() {
        assert_eq!(sanitize_and_normalize_path("/.").unwrap(), "/");
        assert_eq!(sanitize_and_normalize_path("/./").unwrap(), "/");
        assert_eq!(sanitize_and_normalize_path("/api/./v1/./users").unwrap(), "/api/v1/users");
        assert_eq!(sanitize_and_normalize_path("/api/v1/.").unwrap(), "/api/v1/");
        assert_eq!(sanitize_and_normalize_path("/api/v1/./").unwrap(), "/api/v1/");
    }

    #[test]
    fn test_unreserved_characters_percent_decoded() {
        // %41 -> 'A', %42 -> 'B'
        assert_eq!(sanitize_and_normalize_path("/%41%42/users").unwrap(), "/AB/users");
        // %2e -> '.'
        assert_eq!(sanitize_and_normalize_path("/api/%2e/users").unwrap(), "/api/users");
    }

    #[test]
    fn test_reserved_characters_remain_percent_encoded() {
        // Space (%20) remains percent encoded
        assert_eq!(
            sanitize_and_normalize_path("/api/search/hello%20world").unwrap(),
            "/api/search/hello%20world"
        );
    }

    #[test]
    fn test_path_traversal_rejected() {
        assert_eq!(
            sanitize_and_normalize_path("/..").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/../admin").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/../admin").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/..").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/../").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
    }

    #[test]
    fn test_percent_encoded_traversal_rejected() {
        assert_eq!(
            sanitize_and_normalize_path("/%2e%2e").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/%2E%2E").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/%2e%2e/admin").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/.%2e/admin").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/%2e./admin").unwrap_err(),
            PathSanitizeError::PathTraversal
        );
    }

    #[test]
    fn test_encoded_slash_rejected() {
        assert_eq!(
            sanitize_and_normalize_path("/public%2fadmin").unwrap_err(),
            PathSanitizeError::IllegalEncodedSlash
        );
        assert_eq!(
            sanitize_and_normalize_path("/public%2Fadmin").unwrap_err(),
            PathSanitizeError::IllegalEncodedSlash
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/..%2fadmin").unwrap_err(),
            PathSanitizeError::IllegalEncodedSlash
        );
    }

    #[test]
    fn test_null_bytes_rejected() {
        assert_eq!(
            sanitize_and_normalize_path("/public%00admin").unwrap_err(),
            PathSanitizeError::IllegalNullByte
        );
        assert_eq!(
            sanitize_and_normalize_path("/public\0admin").unwrap_err(),
            PathSanitizeError::IllegalNullByte
        );
    }

    #[test]
    fn test_backslashes_rejected() {
        assert_eq!(
            sanitize_and_normalize_path("/public\\admin").unwrap_err(),
            PathSanitizeError::IllegalBackslash
        );
        assert_eq!(
            sanitize_and_normalize_path("/public%5cadmin").unwrap_err(),
            PathSanitizeError::IllegalBackslash
        );
        assert_eq!(
            sanitize_and_normalize_path("/public%5Cadmin").unwrap_err(),
            PathSanitizeError::IllegalBackslash
        );
    }

    #[test]
    fn test_double_encoding_rejected() {
        assert_eq!(
            sanitize_and_normalize_path("/public/%252e%252e/admin").unwrap_err(),
            PathSanitizeError::DoubleEncoding
        );
        assert_eq!(
            sanitize_and_normalize_path("/public/%252fadmin").unwrap_err(),
            PathSanitizeError::DoubleEncoding
        );
    }

    #[test]
    fn test_malformed_percent_encoding_rejected() {
        assert_eq!(
            sanitize_and_normalize_path("/api%").unwrap_err(),
            PathSanitizeError::InvalidEncoding
        );
        assert_eq!(
            sanitize_and_normalize_path("/api%2").unwrap_err(),
            PathSanitizeError::InvalidEncoding
        );
        assert_eq!(
            sanitize_and_normalize_path("/api%zz").unwrap_err(),
            PathSanitizeError::InvalidEncoding
        );
    }

    #[test]
    fn test_sanitize_and_normalize_uri_preserves_query() {
        let uri: Uri = "/api//users?sort=desc&limit=10".parse().unwrap();
        let cleaned = sanitize_and_normalize_uri(&uri).unwrap();
        assert_eq!(cleaned.to_string(), "/api/users?sort=desc&limit=10");

        let bad_uri: Uri = "/api/../admin?token=secret".parse().unwrap();
        assert_eq!(
            sanitize_and_normalize_uri(&bad_uri).unwrap_err(),
            PathSanitizeError::PathTraversal
        );
    }

    #[tokio::test]
    async fn test_path_sanitizer_layer_service() {
        use tower::ServiceExt;

        // Inner service echoes back the URI path it received
        let inner = tower::service_fn(|req: Request<Full<Bytes>>| async move {
            let path = req.uri().path().to_string();
            let body: ServiceRespBody = Full::new(Bytes::from(path)).map_err(SrvError::from).boxed();
            Ok::<_, SrvError>(Response::builder().status(StatusCode::OK).body(body).unwrap())
        });

        let mut svc = PathSanitizerLayer::new("test_server").layer(inner);

        // 1. Valid path with double slashes collapsed
        let req = Request::builder().uri("//api///users").body(Full::new(Bytes::new())).unwrap();
        let resp = svc.ready().await.unwrap().call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "/api/users");

        // 2. Traversal rejected with 400 Bad Request
        let req = Request::builder().uri("/public/../admin").body(Full::new(Bytes::new())).unwrap();
        let resp = svc.ready().await.unwrap().call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 3. Encoded traversal rejected with 400 Bad Request
        let req = Request::builder().uri("/public/%2e%2e/admin").body(Full::new(Bytes::new())).unwrap();
        let resp = svc.ready().await.unwrap().call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 4. Encoded slash rejected with 400 Bad Request
        let req = Request::builder().uri("/public%2fadmin").body(Full::new(Bytes::new())).unwrap();
        let resp = svc.ready().await.unwrap().call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 5. Encoded null byte rejected with 400 Bad Request
        let req = Request::builder().uri("/public%00admin").body(Full::new(Bytes::new())).unwrap();
        let resp = svc.ready().await.unwrap().call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 6. Backslash rejected with 400 Bad Request
        let req = Request::builder().uri("/public\\admin").body(Full::new(Bytes::new())).unwrap();
        let resp = svc.ready().await.unwrap().call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 7. Semicolon matrix parameters (raw and %3b) rejected with 400 Bad Request
        let req = Request::builder().uri("/api/Admin;jsessionid=1").body(Full::new(Bytes::new())).unwrap();
        let resp = svc.ready().await.unwrap().call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let req = Request::builder().uri("/api/Admin%3bv=1").body(Full::new(Bytes::new())).unwrap();
        let resp = svc.ready().await.unwrap().call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let metrics = crate::configuration::ServerMetrics::for_server("test_server");
        assert!(
            metrics
                .blocked_path_sanitizer
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 5
        );
        assert_eq!(
            metrics
                .blocked_inspection
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn test_normalize_segment_preserves_utf8_and_bounds_truncated_percent() {
        assert_eq!(
            sanitize_and_normalize_path("/café-%7e"),
            Ok("/café-~".to_string()),
            "multi-byte UTF-8 characters must be preserved without Latin-1 mojibake"
        );
        assert_eq!(
            sanitize_and_normalize_path("/%"),
            Err(PathSanitizeError::InvalidEncoding),
            "truncated '%' escape must return InvalidEncoding instead of panicking"
        );
        assert_eq!(
            sanitize_and_normalize_path("/abc%2"),
            Err(PathSanitizeError::InvalidEncoding)
        );
    }
}
