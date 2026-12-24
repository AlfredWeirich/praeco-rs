//! Pre-parsed HTTP security headers Tower middleware, re-exported from [`praeco_shield`].

pub use praeco_shield::{
    SecurityHeadersFuture, SecurityHeadersLayer, SecurityHeadersService as SecurityHeadersMiddleware,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configuration::SecurityHeadersConfig;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::header::{
        CONTENT_SECURITY_POLICY, HeaderValue, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY,
        X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
    };
    use hyper::{Request, Response};
    use tower::{Layer, ServiceExt, service_fn};

    #[tokio::test]
    async fn test_security_headers_preparses_and_shares_header_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = SecurityHeadersConfig {
            content_security_policy: "default-src 'self'".to_string(),
            // Invalid header value (contains newline) must be ignored cleanly at construction
            x_frame_options: "DENY\r\ninjected: 1".to_string(),
            ..Default::default()
        };

        let layer = SecurityHeadersLayer::new(cfg);
        let svc1 = layer.layer(service_fn(|_req: Request<Full<Bytes>>| async {
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
        }));
        let svc2 = svc1.clone();
        assert!(svc1.shares_precomputed_headers(&svc2));

        let resp = svc1
            .oneshot(Request::new(Full::new(Bytes::new())))
            .await?;
        let headers = resp.headers();
        assert_eq!(
            headers
                .get(CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'self'")
        );
        assert!(headers.get(STRICT_TRANSPORT_SECURITY).is_some());
        assert!(headers.get(X_CONTENT_TYPE_OPTIONS).is_some());
        assert!(headers.get(REFERRER_POLICY).is_some());
        assert!(
            headers.get(X_FRAME_OPTIONS).is_none(),
            "invalid X-Frame-Options must not be inserted"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_security_headers_preserve_upstream_keeps_existing_and_fills_missing()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = SecurityHeadersConfig {
            preserve_upstream: true,
            ..Default::default()
        };

        let layer = SecurityHeadersLayer::new(cfg);
        let svc = layer.layer(service_fn(|_req: Request<Full<Bytes>>| async {
            let mut resp = Response::new(Full::new(Bytes::from_static(b"ok")));
            resp.headers_mut().insert(
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'self'; script-src 'self' 'nonce-abc123'"),
            );
            resp.headers_mut()
                .insert(X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
            Ok::<_, std::convert::Infallible>(resp)
        }));

        let resp = svc.oneshot(Request::new(Full::new(Bytes::new()))).await?;
        let headers = resp.headers();

        // Upstream-supplied CSP and X-Frame-Options must remain untouched
        assert_eq!(
            headers
                .get(CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'self'; script-src 'self' 'nonce-abc123'")
        );
        assert_eq!(
            headers.get(X_FRAME_OPTIONS).and_then(|v| v.to_str().ok()),
            Some("SAMEORIGIN")
        );

        // Missing headers (HSTS, X-Content-Type-Options, Referrer-Policy) must still be filled
        assert!(headers.get(STRICT_TRANSPORT_SECURITY).is_some());
        assert_eq!(
            headers
                .get(X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            headers.get(REFERRER_POLICY).and_then(|v| v.to_str().ok()),
            Some("strict-origin-when-cross-origin")
        );
        Ok(())
    }
}
