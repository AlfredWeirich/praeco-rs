//! # IP Allowlist / Blocklist (CIDR) Middleware
//!
//! Backed by [`praeco_shield::cidr`] with [`ServerMetrics`](crate::configuration::ServerMetrics)
//! integration via [`praeco_shield::ShieldObserver`].

use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use anyhow::{Error, anyhow};
use http_body_util::BodyExt;
use hyper::{Request, Response};
use pin_project::pin_project;
use tower::{Layer, Service};

use crate::ServiceRespBody;

pub use praeco_shield::{
    IpCidr, IpFilterRejection, extract_client_ip, extract_client_ip_with_hops, unwrap_ipv4_mapped,
};
pub(crate) use praeco_shield::extract_forwarded_ip_from_headers;

struct ServerIpFilterObserver(&'static str);

impl praeco_shield::ShieldObserver for ServerIpFilterObserver {
    fn on_blocked_ip(&self, _rejection: &IpFilterRejection) {
        crate::configuration::ServerMetrics::inc_blocked_ip_filter(self.0);
    }
}

// ============================================================================
//  Tower Layer & Service Implementation
// ============================================================================

/// A Tower [`Layer`] that filters incoming HTTP requests by client IP against
/// pre-compiled `allow_cidrs` and `deny_cidrs` lists.
#[derive(Debug, Clone)]
pub struct IpFilterLayer {
    inner: praeco_shield::IpFilterLayer,
}

impl IpFilterLayer {
    /// Creates a new [`IpFilterLayer`] from pre-compiled [`IpCidr`] vectors.
    pub fn new(
        allow_cidrs: Vec<IpCidr>,
        deny_cidrs: Vec<IpCidr>,
        server_name: &'static str,
    ) -> Self {
        let policy = praeco_shield::IpAccessPolicy::new(allow_cidrs, deny_cidrs);
        Self {
            inner: praeco_shield::IpFilterLayer::new(policy)
                .with_label(server_name)
                .with_observer(Arc::new(ServerIpFilterObserver(server_name))),
        }
    }

    /// Parses string slices of `allow_cidrs` and `deny_cidrs` into an [`IpFilterLayer`].
    ///
    /// # Errors
    ///
    /// Returns an error if any CIDR string in `allow` or `deny` is invalid.
    pub fn from_cidr_strings(
        allow: &[String],
        deny: &[String],
        trust_forwarded_headers: bool,
        server_name: &'static str,
    ) -> Result<Self, Error> {
        let mut allow_cidrs = Vec::with_capacity(allow.len());
        for raw in allow {
            let cidr = IpCidr::parse(raw).map_err(|e| {
                anyhow!(
                    "{}: Invalid CIDR in [Server.Layers.IpFilter].allow_cidrs: {}",
                    server_name,
                    e
                )
            })?;
            allow_cidrs.push(cidr);
        }

        let mut deny_cidrs = Vec::with_capacity(deny.len());
        for raw in deny {
            let cidr = IpCidr::parse(raw).map_err(|e| {
                anyhow!(
                    "{}: Invalid CIDR in [Server.Layers.IpFilter].deny_cidrs: {}",
                    server_name,
                    e
                )
            })?;
            deny_cidrs.push(cidr);
        }

        Ok(Self::new(allow_cidrs, deny_cidrs, server_name)
            .with_trust_forwarded_headers(trust_forwarded_headers))
    }

    /// Configures whether `X-Forwarded-For` and `X-Real-IP` headers should be
    /// trusted when the underlying socket IP is unspecified (`0.0.0.0` / `::`).
    pub fn with_trust_forwarded_headers(mut self, trust: bool) -> Self {
        self.inner = self.inner.with_trust_forwarded_headers(trust);
        self
    }

    /// Configures how many trusted reverse-proxy hops are skipped from the right
    /// of `X-Forwarded-For` (default: `1`; `0` ignores `X-Forwarded-For`).
    pub fn with_trusted_proxy_hops(mut self, hops: usize) -> Self {
        self.inner = self.inner.with_trusted_proxy_hops(hops);
        self
    }
}

impl<S> Layer<S> for IpFilterLayer {
    type Service = IpFilterService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        IpFilterService {
            inner: self.inner.layer(inner),
        }
    }
}

/// Tower [`Service`] that enforces IP allowlist and blocklist rules.
#[derive(Clone)]
pub struct IpFilterService<S> {
    inner: praeco_shield::IpFilterService<S>,
}

impl<S> IpFilterService<S> {
    /// Evaluates the extracted client IP against `deny_cidrs` (first) and
    /// `allow_cidrs` (second).
    pub fn evaluate_ip(&self, client_ip: Option<IpAddr>) -> Result<(), IpFilterRejection> {
        self.inner.evaluate_ip(client_ip)
    }
}

/// Zero-allocation future returned by [`IpFilterService`].
#[pin_project]
pub struct IpFilterFuture<F> {
    #[pin]
    inner: praeco_shield::IpFilterFuture<F, ServiceRespBody>,
}

impl<F, E> Future for IpFilterFuture<F>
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

impl<S, ReqBody> Service<Request<ReqBody>> for IpFilterService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ServiceRespBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response<ServiceRespBody>;
    type Error = S::Error;
    type Future = IpFilterFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        IpFilterFuture {
            inner: self.inner.call(req),
        }
    }
}

// ============================================================================
//  Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SrvError;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::StatusCode;
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use tower::ServiceExt;

    #[test]
    fn test_ip_cidr_parse_and_contains_ipv4() {
        let cidr = IpCidr::parse("10.0.0.0/8").unwrap();
        assert!(cidr.contains("10.0.0.1".parse().unwrap()));
        assert!(cidr.contains("10.255.255.254".parse().unwrap()));
        assert!(!cidr.contains("11.0.0.1".parse().unwrap()));

        // Single host without /32
        let host = IpCidr::parse("192.168.1.42").unwrap();
        assert_eq!(host.to_string(), "192.168.1.42/32");
        assert!(host.contains("192.168.1.42".parse().unwrap()));
        assert!(!host.contains("192.168.1.43".parse().unwrap()));

        // /0 matches all IPv4 addresses
        let all_v4 = IpCidr::parse("0.0.0.0/0").unwrap();
        assert!(all_v4.contains("1.2.3.4".parse().unwrap()));
        assert!(all_v4.contains("255.255.255.255".parse().unwrap()));
        assert!(!all_v4.contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn test_ip_cidr_parse_and_contains_ipv6() {
        let cidr = IpCidr::parse("2001:db8:abcd::/48").unwrap();
        assert!(cidr.contains("2001:db8:abcd:0001::1".parse().unwrap()));
        assert!(cidr.contains("2001:db8:abcd:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!cidr.contains("2001:db8:abce::1".parse().unwrap()));

        // Single IPv6 host without /128
        let loopback = IpCidr::parse("::1").unwrap();
        assert_eq!(loopback.to_string(), "::1/128");
        assert!(loopback.contains("::1".parse().unwrap()));
        assert!(!loopback.contains("::2".parse().unwrap()));
    }

    #[test]
    fn test_ipv4_mapped_ipv6_canonicalization() {
        let deny_v4 = IpCidr::parse("10.99.0.0/16").unwrap();
        // Dual-stack socket address ::ffff:10.99.1.25 must match the IPv4 CIDR 10.99.0.0/16
        let mapped_ip: IpAddr = "::ffff:10.99.1.25".parse().unwrap();
        assert!(deny_v4.contains(mapped_ip));

        let safe_mapped: IpAddr = "::ffff:10.1.1.25".parse().unwrap();
        assert!(!deny_v4.contains(safe_mapped));
    }

    #[test]
    fn test_invalid_cidr_rejected() {
        assert!(IpCidr::parse("").is_err());
        assert!(IpCidr::parse("10.0.0.0/33").is_err());
        assert!(IpCidr::parse("2001:db8::/129").is_err());
        assert!(IpCidr::parse("10.0.0.0/8/16").is_err());
        assert!(IpCidr::parse("not-an-ip/24").is_err());
        assert!(IpCidr::parse("10.0.0.1/abc").is_err());
    }

    #[tokio::test]
    async fn test_deny_takes_precedence_over_allow() {
        let layer = IpFilterLayer::from_cidr_strings(
            &["10.0.0.0/8".to_string(), "127.0.0.1/32".to_string()],
            &["10.99.0.0/16".to_string()],
            false,
            "test_srv",
        )
        .unwrap();

        let inner = tower::service_fn(|_req: Request<Full<Bytes>>| async move {
            let body: ServiceRespBody = Full::new(Bytes::from_static(b"OK"))
                .map_err(SrvError::from)
                .boxed();
            Ok::<_, Infallible>(Response::new(body))
        });

        let svc = layer.layer(inner);

        // 1. Allowed IP inside 10.0.0.0/8 (10.1.2.3) -> 200 OK
        let mut req_ok = Request::builder().uri("/admin").body(Full::new(Bytes::new())).unwrap();
        req_ok
            .extensions_mut()
            .insert("10.1.2.3:54321".parse::<SocketAddr>().unwrap());
        let resp_ok = svc.clone().oneshot(req_ok).await.unwrap();
        assert_eq!(resp_ok.status(), StatusCode::OK);

        // 2. Denied IP inside carved-out 10.99.0.0/16 (10.99.5.10) -> 403 Forbidden
        let mut req_denied = Request::builder().uri("/admin").body(Full::new(Bytes::new())).unwrap();
        req_denied
            .extensions_mut()
            .insert("10.99.5.10:54321".parse::<SocketAddr>().unwrap());
        let resp_denied = svc.clone().oneshot(req_denied).await.unwrap();
        assert_eq!(resp_denied.status(), StatusCode::FORBIDDEN);

        // 3. IP outside 10.0.0.0/8 and 127.0.0.1/32 (192.168.1.10) -> 403 Forbidden
        let mut req_outside = Request::builder().uri("/admin").body(Full::new(Bytes::new())).unwrap();
        req_outside
            .extensions_mut()
            .insert("192.168.1.10:54321".parse::<SocketAddr>().unwrap());
        let resp_outside = svc.clone().oneshot(req_outside).await.unwrap();
        assert_eq!(resp_outside.status(), StatusCode::FORBIDDEN);

        // 4. Missing SocketAddr when allow_cidrs is non-empty -> Fail-Closed (403 Forbidden)
        let req_no_ip = Request::builder().uri("/admin").body(Full::new(Bytes::new())).unwrap();
        let resp_no_ip = svc.oneshot(req_no_ip).await.unwrap();
        assert_eq!(resp_no_ip.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_trust_forwarded_headers_when_socket_unspecified() {
        let layer = IpFilterLayer::from_cidr_strings(
            &["198.51.100.0/24".to_string()],
            &["198.51.100.99/32".to_string()],
            true,
            "test_srv",
        )
        .unwrap();

        let inner = tower::service_fn(|_req: Request<Full<Bytes>>| async move {
            let body: ServiceRespBody = Full::new(Bytes::from_static(b"OK"))
                .map_err(SrvError::from)
                .boxed();
            Ok::<_, Infallible>(Response::new(body))
        });

        let svc = layer.layer(inner);

        // 1. Default trusted_proxy_hops = 1: rightmost entry wins; spoofed leftmost is ignored
        let mut req_allowed = Request::builder()
            .uri("/api")
            .header("x-forwarded-for", "203.0.113.55, 198.51.100.42")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req_allowed
            .extensions_mut()
            .insert("0.0.0.0:0".parse::<SocketAddr>().unwrap());
        let resp_allowed = svc.clone().oneshot(req_allowed).await.unwrap();
        assert_eq!(resp_allowed.status(), StatusCode::OK);

        // 2. Spoofing attack: client puts allowed IP on the left while proxy appends untrusted 10.0.0.1 on the right -> 403
        let mut req_spoof = Request::builder()
            .uri("/api")
            .header("x-forwarded-for", "198.51.100.42, 10.0.0.1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req_spoof
            .extensions_mut()
            .insert("0.0.0.0:0".parse::<SocketAddr>().unwrap());
        let resp_spoof = svc.clone().oneshot(req_spoof).await.unwrap();
        assert_eq!(resp_spoof.status(), StatusCode::FORBIDDEN);

        // 3. Unspecified socket IP + denied X-Forwarded-For -> 403 Forbidden
        let mut req_denied = Request::builder()
            .uri("/api")
            .header("x-forwarded-for", "198.51.100.99")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req_denied
            .extensions_mut()
            .insert("0.0.0.0:0".parse::<SocketAddr>().unwrap());
        let resp_denied = svc.oneshot(req_denied).await.unwrap();
        assert_eq!(resp_denied.status(), StatusCode::FORBIDDEN);

        // 4. Multi-hop configuration (trusted_proxy_hops = 2) skips outer proxy 10.0.0.1
        let two_hop_svc = IpFilterLayer::from_cidr_strings(
            &["198.51.100.0/24".to_string()],
            &["198.51.100.99/32".to_string()],
            true,
            "test_srv",
        )
        .unwrap()
        .with_trusted_proxy_hops(2)
        .layer(tower::service_fn(|_req: Request<Full<Bytes>>| async move {
            let body: ServiceRespBody = Full::new(Bytes::from_static(b"OK"))
                .map_err(SrvError::from)
                .boxed();
            Ok::<_, Infallible>(Response::new(body))
        }));
        let mut req_two_hop = Request::builder()
            .uri("/api")
            .header("x-forwarded-for", "203.0.113.1, 198.51.100.42, 10.0.0.1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req_two_hop
            .extensions_mut()
            .insert("0.0.0.0:0".parse::<SocketAddr>().unwrap());
        let resp_two_hop = two_hop_svc.oneshot(req_two_hop).await.unwrap();
        assert_eq!(resp_two_hop.status(), StatusCode::OK);

        // 5. Empty/malformed intermediate hops, ::ffff:0.0.0.0, and trusted_proxy_hops == 0 fail closed
        let mut hdrs_empty_hop = hyper::HeaderMap::new();
        hdrs_empty_hop.insert(
            "x-forwarded-for",
            hyper::header::HeaderValue::from_static("198.51.100.42, , 10.0.0.1"),
        );
        assert_eq!(extract_forwarded_ip_from_headers(&hdrs_empty_hop, 3), None);

        let mut hdrs_mapped_unspec = hyper::HeaderMap::new();
        hdrs_mapped_unspec.insert(
            "x-forwarded-for",
            hyper::header::HeaderValue::from_static("::ffff:0.0.0.0"),
        );
        assert_eq!(
            extract_forwarded_ip_from_headers(&hdrs_mapped_unspec, 1),
            None
        );

        let mut hdrs_xrip = hyper::HeaderMap::new();
        hdrs_xrip.insert(
            "x-real-ip",
            hyper::header::HeaderValue::from_static("198.51.100.42"),
        );
        assert_eq!(extract_forwarded_ip_from_headers(&hdrs_xrip, 0), None);

        let mut hdrs_xrip_unspec = hyper::HeaderMap::new();
        hdrs_xrip_unspec.insert(
            "x-real-ip",
            hyper::header::HeaderValue::from_static("::ffff:0.0.0.0"),
        );
        assert_eq!(
            extract_forwarded_ip_from_headers(&hdrs_xrip_unspec, 1),
            None
        );

        // Dual-stack unspecified socket [::ffff:0.0.0.0]:0 falls through to XFF when trusted
        let mut req_mapped_sock = Request::builder()
            .uri("/api")
            .header("x-forwarded-for", "198.51.100.42")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req_mapped_sock
            .extensions_mut()
            .insert("[::ffff:0.0.0.0]:0".parse::<SocketAddr>().unwrap());
        assert_eq!(
            extract_client_ip_with_hops(&req_mapped_sock, true, 1),
            Some("198.51.100.42".parse().unwrap())
        );
    }
}
