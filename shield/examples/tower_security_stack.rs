//! Composing `praeco-shield` Tower security layers with a custom `ShieldObserver`.
//!
//! Run with:
//! `cargo run -p praeco-shield --no-default-features --features tower --example tower_security_stack`

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::{Request, Response, header};
use http_body_util::{BodyExt, Full};
use praeco_shield::{
    IpFilterLayer, IpFilterRejection, LimitedBody, MaxPayloadLayer, PathSanitizeError,
    PathSanitizerLayer, PayloadBodyError, PayloadRejectStage, SecurityHeadersConfig,
    SecurityHeadersLayer, ShieldObserver, TraceIdLayer,
};
use tower::{ServiceBuilder, ServiceExt, service_fn};

#[derive(Default)]
struct MetricsObserver {
    blocked_paths: AtomicUsize,
    blocked_ips: AtomicUsize,
    payload_too_large: AtomicUsize,
}

impl ShieldObserver for MetricsObserver {
    fn on_blocked_path(&self, _err: &PathSanitizeError) {
        self.blocked_paths.fetch_add(1, Ordering::Relaxed);
    }

    fn on_blocked_ip(&self, _rejection: &IpFilterRejection) {
        self.blocked_ips.fetch_add(1, Ordering::Relaxed);
    }

    fn on_payload_too_large(&self, _stage: PayloadRejectStage) {
        self.payload_too_large.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let observer = Arc::new(MetricsObserver::default());

    let app = service_fn(|mut req: Request<LimitedBody<Full<Bytes>>>| async move {
        let trace_id = req.extensions().get::<String>().cloned().unwrap_or_default();
        let path = req.uri().path().to_string();
        let bytes = req.body_mut().collect().await?.to_bytes();
        let reply = format!("path={path} len={} trace={trace_id}", bytes.len());
        Ok::<_, PayloadBodyError<std::convert::Infallible>>(Response::new(Full::new(Bytes::from(
            reply,
        ))))
    });

    let svc = ServiceBuilder::new()
        .layer(TraceIdLayer::new())
        .layer(SecurityHeadersLayer::new(SecurityHeadersConfig::default()))
        .layer(
            IpFilterLayer::from_cidr_strings(&["10.0.0.0/8"], &["10.99.0.0/16"])?
                .with_observer(observer.clone()),
        )
        .layer(PathSanitizerLayer::new().with_observer(observer.clone()))
        .layer(MaxPayloadLayer::new(32).with_observer(observer.clone()))
        .service(app);

    // 1. Valid request from allowed IP with messy path
    let mut ok_req = Request::builder()
        .uri("//api/./items")
        .body(Full::new(Bytes::from_static(b"hello")))?;
    ok_req
        .extensions_mut()
        .insert("10.1.2.3:4000".parse::<SocketAddr>()?);
    let ok_resp = svc.clone().oneshot(ok_req).await?;
    println!(
        "Allowed: status={} x-frame-options={:?}",
        ok_resp.status(),
        ok_resp.headers().get(header::X_FRAME_OPTIONS)
    );

    // 2. Traversal attack -> 400 Bad Request
    let mut bad_path = Request::builder()
        .uri("/public/%2e%2e/secret")
        .body(Full::new(Bytes::new()))?;
    bad_path
        .extensions_mut()
        .insert("10.1.2.3:4000".parse::<SocketAddr>()?);
    let bad_path_resp = svc.clone().oneshot(bad_path).await?;
    println!("Traversal: status={}", bad_path_resp.status());

    // 3. Blocked IP -> 403 Forbidden
    let mut bad_ip = Request::builder()
        .uri("/api/items")
        .body(Full::new(Bytes::new()))?;
    bad_ip
        .extensions_mut()
        .insert("10.99.1.1:4000".parse::<SocketAddr>()?);
    let bad_ip_resp = svc.clone().oneshot(bad_ip).await?;
    println!("Denied IP: status={}", bad_ip_resp.status());

    // 4. Oversized body -> 413 Payload Too Large
    let mut big_req = Request::builder()
        .uri("/api/items")
        .body(Full::new(Bytes::from(vec![b'X'; 64])))?;
    big_req
        .extensions_mut()
        .insert("10.1.2.3:4000".parse::<SocketAddr>()?);
    let big_resp = svc.oneshot(big_req).await?;
    println!("Oversized: status={}", big_resp.status());

    println!(
        "Observer totals: blocked_paths={}, blocked_ips={}, payload_too_large={}",
        observer.blocked_paths.load(Ordering::Relaxed),
        observer.blocked_ips.load(Ordering::Relaxed),
        observer.payload_too_large.load(Ordering::Relaxed),
    );
    Ok(())
}
