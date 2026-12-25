//! Integration Tests for `praeco-rs` (`server`).
//!
//! These tests verify the end-to-end assembly and execution of the Praeco Gateway
//! service stack (`build_service_stack`, `apply_layers`, `ConnectionHandler`,
//! `serve_http_connection`, `serve_tls_connection`, and `run_tunnel_over_stream`)
//! using realistic TOML configurations over in-memory `tokio::io::duplex` streams.

use std::net::SocketAddr;
use std::sync::{Arc, Once};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
#[cfg(feature = "relay")]
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;

#[cfg(feature = "http3")]
use praeco_rs::run_dual_stack;
#[cfg(feature = "relay")]
use praeco_rs::configuration::TunnelConfig;
#[cfg(any(feature = "relay", feature = "http3"))]
use praeco_rs::connection_tracker::ConnectionTracker;
#[cfg(feature = "relay")]
use praeco_rs::run_tunnel_over_stream;
use praeco_rs::{
    BoxCloneSyncServiceExt, ConnectionHandler, ServiceRespBody, SrvBody, SrvError,
    build_rustls_config, build_service_stack, build_service_stack_with_base,
    configuration::{Config, Layers, Protocol, SecurityHeadersConfig, ServerConfig, ServerMetrics},
    run_servers, serve_http_connection, serve_tls_connection,
};

static INIT_CRYPTO: Once = Once::new();

fn ensure_crypto_provider() {
    INIT_CRYPTO.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        praeco_rs::middleware::admin::init_process_start_time();
    });
}

/// Helper to parse a TOML configuration string and return the first finalized `ServerConfig`.
fn parse_server_config(toml_str: &str) -> Arc<ServerConfig> {
    ensure_crypto_provider();
    let mut config: Config = toml::from_str(toml_str).expect("valid test TOML config");
    for srv in config.servers.iter_mut() {
        srv.finalize().expect("ServerConfig::finalize must succeed");
    }
    Arc::new(config.servers.into_iter().next().expect("at least one [[Server]]"))
}

/// Helper to build a TLS client connector trusting the ephemeral `TestPki`'s `public_ca.pem`.
fn build_public_tls_connector(
    pki: &common::test_pki::TestPki,
    alpn_protocols: Vec<Vec<u8>>,
) -> tokio_rustls::TlsConnector {
    ensure_crypto_provider();
    let mut root_store = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&pki.public_ca_pem).expect("read public_ca.pem") {
        root_store
            .add(cert.expect("parse public_ca.pem"))
            .expect("add public_ca.pem");
    }
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("safe default TLS protocol versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    client_cfg.alpn_protocols = alpn_protocols;
    tokio_rustls::TlsConnector::from(Arc::new(client_cfg))
}

/// 1. Full Pipeline Integration Test (EchoService + Middleware Stack over HTTP/1.1).
///
/// Verifies:
/// - `TraceId`, `Timing`, `Counter`, `PathSanitizer`, `Inspection`, `Compression`,
///   `MaxPayload`, `SecurityHeaders`, and `AltSvc` layers assembled via `build_service_stack`.
/// - Universal response headers (`cache-control: no-store`, `x-trace-id`, `alt-svc`,
///   and configured `SecurityHeaders`).
/// - Automatic gzip response compression when `Accept-Encoding: gzip` is sent.
/// - RFC 3986 path traversal rejection (`400 Bad Request` on `/api/../secret`).
/// - `InspectionLayer` path/method enforcement (`403 Forbidden` / `405 Method Not Allowed`).
/// - `MaxPayloadLayer` enforcement (`413 Payload Too Large` when payload exceeds limit).
#[tokio::test]
async fn test_full_pipeline_echo_and_middleware_stack_over_http_stream() {
    let toml_cfg = r#"
        [[Server]]
        name = "IntegrationEchoServer"
        ip = "127.0.0.1"
        port = 8443
        protocol = "http"
        service = "Echo"
        authentication = "None"

        [Server.AllowedPathes.GET]
        "/name" = ["^/name$"]
        "/health" = ["^/health$"]

        [Server.AllowedPathes.POST]
        "/" = ["^/$"]

        [Server.Layers]
        enabled = [
            "TraceId",
            "Timing",
            "Counter",
            "PathSanitizer",
            "SecurityHeaders",
            "AltSvc",
            "Inspection",
            "MaxPayload",
            "Compression",
        ]

        [Server.Layers.MaxPayload]
        max_bytes = 64

        [Server.Layers.SecurityHeaders]
        content_security_policy = "default-src 'self'"
        strict_transport_security = "max-age=63072000; includeSubDomains"
        x_content_type_options = "nosniff"
        x_frame_options = "DENY"
    "#;

    let server_config = parse_server_config(toml_cfg);
    let stack = build_service_stack(&server_config).expect("build_service_stack must succeed");

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let cancel_token = CancellationToken::new();
    let srv_token = cancel_token.clone();
    let peer_addr: SocketAddr = "198.51.100.42:50000".parse().unwrap();
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());

    let server_task = tokio::spawn(async move {
        let handler =
            ConnectionHandler::new(stack, peer_addr, Vec::new(), None, None, oid_mapping);
        serve_http_connection(server_io, handler, srv_token).await;
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("HTTP/1.1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // (A) Valid GET request with Accept-Encoding: gzip
    let req = Request::builder()
        .method(Method::GET)
        .uri("/name")
        .header("host", "localhost:8443")
        .header("accept-encoding", "gzip")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.expect("GET /name");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        resp.headers()
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok()),
        Some("max-age=63072000; includeSubDomains")
    );
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert!(resp.headers().contains_key("alt-svc"));
    assert_eq!(
        resp.headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let _ = resp.into_body().collect().await.unwrap();

    // (B) Path traversal attempt must be rejected with 400 Bad Request by PathSanitizerLayer
    let traversal_req = Request::builder()
        .method(Method::GET)
        .uri("/name/../etc/passwd")
        .header("host", "localhost:8443")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let traversal_resp = sender
        .send_request(traversal_req)
        .await
        .expect("GET traversal");
    assert_eq!(traversal_resp.status(), StatusCode::BAD_REQUEST);
    let _ = traversal_resp.into_body().collect().await.unwrap();

    // (C) Disallowed path must be rejected by InspectionLayer with 403 Forbidden
    let forbidden_req = Request::builder()
        .method(Method::GET)
        .uri("/admin/secret")
        .header("host", "localhost:8443")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let forbidden_resp = sender
        .send_request(forbidden_req)
        .await
        .expect("GET forbidden");
    assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);
    let _ = forbidden_resp.into_body().collect().await.unwrap();

    // (D) Oversized POST payload (> 64 bytes) must be rejected with 413 Payload Too Large
    let large_body = Bytes::from(vec![b'A'; 128]);
    let large_req = Request::builder()
        .method(Method::POST)
        .uri("/")
        .header("host", "localhost:8443")
        .body(Full::new(large_body))
        .unwrap();
    let large_resp = sender.send_request(large_req).await.expect("POST large");
    assert_eq!(large_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let _ = large_resp.into_body().collect().await.unwrap();

    cancel_token.cancel();
    drop(sender);
    let _ = conn_task.await;
    let _ = server_task.await;
}

/// 2. Admin & Telemetry Service Integration Test.
///
/// Verifies `/healthz`, `/status` (JSON), and `/metrics` (Prometheus exposition format)
/// served through the full `build_service_stack` + `ConnectionHandler` pipeline.
#[tokio::test]
async fn test_admin_and_telemetry_endpoints_integration() {
    let toml_cfg = r#"
        [[Server]]
        name = "IntegrationAdminServer"
        ip = "127.0.0.1"
        port = 9090
        protocol = "http"
        service = "Admin"
        authentication = "None"

        [Server.AllowedPathes.GET]
        "/*" = ["^/.*$"]

        [Server.Layers]
        enabled = ["TraceId", "Counter", "Inspection"]
    "#;

    let server_config = parse_server_config(toml_cfg);
    let stack = build_service_stack(&server_config).expect("build Admin stack");

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let cancel_token = CancellationToken::new();
    let srv_token = cancel_token.clone();
    let peer_addr: SocketAddr = "127.0.0.1:40000".parse().unwrap();
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());

    let server_task = tokio::spawn(async move {
        let handler =
            ConnectionHandler::new(stack, peer_addr, Vec::new(), None, None, oid_mapping);
        serve_http_connection(server_io, handler, srv_token).await;
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("HTTP/1.1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. GET /healthz
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header("host", "localhost:9090")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let health_json: serde_json::Value =
        serde_json::from_slice(&body_bytes).expect("valid JSON from /healthz");
    assert_eq!(health_json["status"], "ok");

    // 2. GET /status
    let req = Request::builder()
        .method(Method::GET)
        .uri("/status")
        .header("host", "localhost:9090")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let status_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let status_json: serde_json::Value =
        serde_json::from_slice(&status_bytes).expect("valid JSON from /status");
    assert_eq!(status_json["status"], "ok");
    assert!(status_json["uptime_seconds"].is_number());

    // 3. GET /metrics
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .header("host", "localhost:9090")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains("praeco_uptime_seconds"));
    assert!(metrics_text.contains("praeco_server_requests_total"));

    // 4. GET /upstreams -> 200 OK
    let req = Request::builder()
        .method(Method::GET)
        .uri("/upstreams")
        .header("host", "localhost:9090")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 5. GET /xstatusx -> 404 Not Found
    let req = Request::builder()
        .method(Method::GET)
        .uri("/xstatusx")
        .header("host", "localhost:9090")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let not_found_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let not_found_json: serde_json::Value =
        serde_json::from_slice(&not_found_bytes).expect("valid JSON error from /xstatusx");
    assert_eq!(not_found_json["error"], "Not Found");

    // 6. Verify TraceLayer recorded response status classes (2xx and 4xx) in /metrics
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .header("host", "localhost:9090")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains(
        r#"praeco_server_responses_total{server="IntegrationAdminServer",status_class="2xx"} 4"#
    ));
    assert!(metrics_text.contains(
        r#"praeco_server_responses_total{server="IntegrationAdminServer",status_class="4xx"} 1"#
    ));
    assert!(metrics_text.contains(
        r#"praeco_server_last_response_ms{server="IntegrationAdminServer"}"#
    ));
    assert!(metrics_text.contains(
        r#"praeco_server_ema_response_ms{server="IntegrationAdminServer"}"#
    ));

    cancel_token.cancel();
    drop(sender);
    let _ = conn_task.await;
    let _ = server_task.await;
}

/// 3. Rate Limiter & IP Filter Enforcement Integration Test.
///
/// Verifies:
/// - `IpFilter` CIDR allow/deny rules based on the connection's `peer_addr`.
/// - `TokenBucketRateLimiter` returning `429 Too Many Requests` with `retry-after`
///   when the bucket is exhausted.
#[tokio::test]
async fn test_rate_limiter_and_ip_filter_integration() {
    let toml_cfg = r#"
        [[Server]]
        name = "IntegrationRateLimitIpServer"
        ip = "127.0.0.1"
        port = 8080
        protocol = "http"
        service = "Echo"
        authentication = "None"

        [Server.AllowedPathes.GET]
        "/*" = ["^/.*$"]

        [Server.Layers]
        enabled = ["TraceId", "IpFilter", "RateLimiter:TokenBucket", "Inspection"]

        [Server.Layers.IpFilter]
        allow_cidrs = ["10.20.0.0/16"]
        deny_cidrs = ["10.20.99.0/24"]
        trust_forwarded_headers = false

        [Server.Layers.TokenBucketRateLimiter]
        max_capacity = 2
        refill = 1
        duration_micros = 5000000
        key_by = "ip"
    "#;

    let server_config = parse_server_config(toml_cfg);
    let stack = build_service_stack(&server_config).expect("build RateLimit+IpFilter stack");
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());

    // (A) Connection from denied subnet 10.20.99.5 -> 403 Forbidden
    {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let token = CancellationToken::new();
        let denied_peer: SocketAddr = "10.20.99.5:12345".parse().unwrap();
        let handler = ConnectionHandler::new(
            stack.clone(),
            denied_peer,
            Vec::new(),
            None,
            None,
            oid_mapping.clone(),
        );
        tokio::spawn(serve_http_connection(server_io, handler, token.clone()));

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("/name")
            .header("host", "localhost")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        token.cancel();
    }

    // (B) Connection from allowed subnet 10.20.1.10 -> first 2 requests 200 OK, 3rd -> 429 Too Many Requests
    {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let token = CancellationToken::new();
        let allowed_peer: SocketAddr = "10.20.1.10:12345".parse().unwrap();
        let handler = ConnectionHandler::new(
            stack,
            allowed_peer,
            Vec::new(),
            None,
            None,
            oid_mapping,
        );
        tokio::spawn(serve_http_connection(server_io, handler, token.clone()));

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        for i in 1..=2 {
            let req = Request::builder()
                .method(Method::GET)
                .uri("/name")
                .header("host", "localhost")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "request #{i} must pass");
            let _ = resp.into_body().collect().await.unwrap();
        }

        // 3rd request exceeds MaxCapacity = 2
        let req3 = Request::builder()
            .method(Method::GET)
            .uri("/name")
            .header("host", "localhost")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp3 = sender.send_request(req3).await.unwrap();
        assert_eq!(resp3.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp3.headers().contains_key("retry-after"));
        token.cancel();
    }
}

/// 4. TLS + HTTP/2 Multiplexing + ArcSwap Hot-Reload Integration Test.
///
/// Verifies:
/// - `build_rustls_config` + `serve_tls_connection` over `tokio::io::duplex`.
/// - ALPN `h2` negotiation and concurrent multiplexed HTTP/2 streams on a single TLS session.
/// - Zero-downtime hot-reload via `ArcSwap<BoxedCloneService>`.
#[tokio::test]
async fn test_tls_http2_multiplexing_and_arcswap_hot_reload() {
    let pki = common::test_pki::TestPki::new();
    let echo_toml = format!(
        r#"
        [[Server]]
        name = "IntegrationTlsH2Server"
        ip = "127.0.0.1"
        port = 8443
        protocol = "https"
        service = "Echo"
        authentication = "None"

        [Server.server_certs]
        ssl_certificate = "{pub_cert}"
        ssl_certificate_key = "{pub_key}"

        [Server.AllowedPathes.GET]
        "/*" = ["^/.*$"]

        [Server.Layers]
        enabled = ["TraceId", "Inspection"]
    "#,
        pub_cert = pki.praeco_public_pem.display(),
        pub_key = pki.praeco_public_key.display(),
    );

    let echo_config = parse_server_config(&echo_toml);
    let rustls_cfg = Arc::new(build_rustls_config(&echo_config).expect("build_rustls_config"));
    let acceptor = tokio_rustls::TlsAcceptor::from(rustls_cfg);

    let initial_stack = build_service_stack(&echo_config).expect("build initial Echo stack");
    let dynamic_stack = Arc::new(ArcSwap::from_pointee(initial_stack));
    let oid_mapping = Arc::new(echo_config.oid_mapping.clone());
    let static_name = echo_config.static_name.unwrap();

    // --- Part A: Concurrent HTTP/2 streams over TLS ---
    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let token = CancellationToken::new();
    let srv_token = token.clone();
    let srv_acceptor = acceptor.clone();
    let srv_stack = dynamic_stack.clone();
    let srv_oids = oid_mapping.clone();

    tokio::spawn(async move {
        let peer: SocketAddr = "198.51.100.10:55555".parse().unwrap();
        serve_tls_connection(
            server_io,
            peer,
            &srv_acceptor,
            &srv_stack,
            &srv_oids,
            srv_token,
            static_name,
        )
        .await
        .expect("serve_tls_connection");
    });

    let connector = build_public_tls_connector(&pki, vec![b"h2".to_vec()]);
    let sni = ServerName::try_from("api.example.test".to_string()).unwrap();
    let tls_client = connector
        .connect(sni, client_io)
        .await
        .expect("TLS H2 connect");
    assert_eq!(tls_client.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_client))
            .await
            .expect("H2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Fire 5 concurrent HTTP/2 requests over the single TLS connection
    let mut handles = Vec::new();
    for i in 0..5 {
        let mut s = sender.clone();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("https://api.example.test/name?id={i}"))
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = s.send_request(req).await.expect("H2 send_request");
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert!(!body.is_empty());
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    token.cancel();

    // --- Part B: Hot-Reload the service stack via ArcSwap to AdminService ---
    let admin_toml = echo_toml.replace("service = \"Echo\"", "service = \"Admin\"");
    let admin_config = parse_server_config(&admin_toml);
    let admin_stack = build_service_stack(&admin_config).expect("build Admin stack");
    dynamic_stack.store(Arc::new(admin_stack));

    let (client_io2, server_io2) = tokio::io::duplex(64 * 1024);
    let token2 = CancellationToken::new();
    let srv_token2 = token2.clone();
    tokio::spawn(async move {
        let peer: SocketAddr = "198.51.100.11:55556".parse().unwrap();
        serve_tls_connection(
            server_io2,
            peer,
            &acceptor,
            &dynamic_stack,
            &oid_mapping,
            srv_token2,
            static_name,
        )
        .await
        .expect("serve_tls_connection after hot-reload");
    });

    let connector1 = build_public_tls_connector(&pki, vec![b"http/1.1".to_vec()]);
    let sni2 = ServerName::try_from("api.example.test".to_string()).unwrap();
    let tls_client2 = connector1.connect(sni2, client_io2).await.unwrap();
    let (mut sender2, conn2) = hyper::client::conn::http1::handshake(TokioIo::new(tls_client2))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn2.await;
    });

    let health_req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header("host", "api.example.test")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let health_resp = sender2.send_request(health_req).await.unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_body = health_resp.into_body().collect().await.unwrap().to_bytes();
    let health_json: serde_json::Value = serde_json::from_slice(&health_body).unwrap();
    assert_eq!(health_json["status"], "ok");
    token2.cancel();

    // Both inbound TLS handshakes negotiate hybrid PQC (X25519MLKEM768) by default
    // and must increment the lock-free ServerMetrics PQC handshake counter.
    let tls_metrics = praeco_rs::configuration::ServerMetrics::for_server(static_name);
    assert!(
        tls_metrics
            .tls_handshakes_pqc
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 2,
        "expected >= 2 PQC TLS handshakes recorded for {static_name}"
    );
}

/// 5. Yamux Tunnel & PROXY Protocol v2 Integration Test (`run_tunnel_over_stream`).
///
/// Verifies that `run_tunnel_over_stream`:
/// 1. Sends `REGISTER <sni> PROXY_V2\n` on the control stream.
/// 2. Multiplexes inbound Yamux streams in `Mode::Client`.
/// 3. Parses the mandatory PROXY v2 header to extract the real client IP (`203.0.113.88:44321`)
///    and enforces `IpFilter` against that real client IP.
/// 4. Terminates end-to-end TLS and serves the full Praeco HTTP stack.
#[cfg(feature = "relay")]
#[tokio::test]
async fn test_run_tunnel_over_stream_with_proxy_protocol_v2() {
    use tokio::io::AsyncBufReadExt;

    let pki = common::test_pki::TestPki::new();
    let toml_cfg = format!(
        r#"
        [[Server]]
        name = "IntegrationTunneledServer"
        ip = "127.0.0.1"
        port = 8443
        protocol = "https"
        service = "Admin"
        authentication = "None"

        [Server.server_certs]
        ssl_certificate = "{pub_cert}"
        ssl_certificate_key = "{pub_key}"

        [Server.AllowedPathes.GET]
        "/*" = ["^/.*$"]

        [Server.Layers]
        enabled = ["TraceId", "IpFilter", "Inspection"]

        [Server.Layers.IpFilter]
        allow_cidrs = ["203.0.113.0/24"]
        deny_cidrs = []
        trust_forwarded_headers = false
    "#,
        pub_cert = pki.praeco_public_pem.display(),
        pub_key = pki.praeco_public_key.display(),
    );

    let server_config = parse_server_config(&toml_cfg);
    let rustls_cfg = Arc::new(build_rustls_config(&server_config).expect("build_rustls_config"));
    let stack = build_service_stack(&server_config).expect("build_service_stack");
    let dynamic_stack = Arc::new(ArcSwap::from_pointee(stack));
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());
    let static_name = server_config.static_name.unwrap();
    let tracker = Arc::new(ConnectionTracker::new(1000, 100));

    let tunnel_cfg = TunnelConfig {
        target_url: "tls://localhost:7001".to_string(),
        sni_domain: "api.example.test".to_string(),
        ca_cert_path: pki.relay_ca_pem.to_string_lossy().to_string(),
        client_cert_path: pki.praeco_client_pem.to_string_lossy().to_string(),
        client_key_path: pki.praeco_client_key.to_string_lossy().to_string(),
        proxy_protocol: true,
        max_yamux_streams: Some(256),
    };

    let (relay_side, praeco_side) = tokio::io::duplex(128 * 1024);
    let cancel_token = CancellationToken::new();
    let tunnel_token = cancel_token.clone();

    let tunnel_handle = tokio::spawn(async move {
        run_tunnel_over_stream(
            praeco_side,
            &tunnel_cfg,
            rustls_cfg,
            dynamic_stack,
            tunnel_token,
            static_name,
            oid_mapping,
            tracker,
        )
        .await
        .expect("run_tunnel_over_stream");
    });

    // Simulate Relay Server reading `REGISTER api.example.test PROXY_V2\n`
    let mut reader = tokio::io::BufReader::new(relay_side);
    let mut reg_line = String::new();
    reader
        .read_line(&mut reg_line)
        .await
        .expect("read REGISTER line");
    assert_eq!(reg_line, "REGISTER api.example.test PROXY_V2\n");

    let relay_stream = reader.into_inner();
    let mut yamux_server =
        yamux::Connection::new(relay_stream.compat(), yamux::Config::default(), yamux::Mode::Server);

    // Open an outbound Yamux stream to Praeco before moving `yamux_server` into the background driver
    let yamux_stream = std::future::poll_fn(|cx| yamux_server.poll_new_outbound(cx))
        .await
        .expect("open yamux stream to Praeco");

    let yamux_driver = tokio::spawn(async move {
        while let Some(Ok(_)) = std::future::poll_fn(|cx| yamux_server.poll_next_inbound(cx)).await
        {}
    });

    let mut compat_stream = yamux_stream.compat();

    let real_client_addr: SocketAddr = "203.0.113.88:44321".parse().unwrap();
    let relay_addr: SocketAddr = "198.51.100.1:443".parse().unwrap();
    let pp_header = common::proxy_protocol::encode_proxy_v2(real_client_addr, relay_addr);
    tokio::io::AsyncWriteExt::write_all(&mut compat_stream, &pp_header)
        .await
        .expect("write PROXY v2 header");

    // Perform end-to-end TLS handshake over the Yamux stream
    let connector = build_public_tls_connector(&pki, vec![b"http/1.1".to_vec()]);
    let sni = ServerName::try_from("api.example.test".to_string()).unwrap();
    let tls_stream = connector
        .connect(sni, compat_stream)
        .await
        .expect("E2E TLS handshake over Yamux stream");

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .expect("HTTP/1.1 handshake over tunnel");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Send GET /healthz through the tunnel (allowed by IpFilter because 203.0.113.88 is in 203.0.113.0/24!)
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header("host", "api.example.test")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender
        .send_request(req)
        .await
        .expect("GET /healthz over tunnel");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body_json["status"], "ok");

    cancel_token.cancel();
    drop(sender);
    yamux_driver.abort();
    let _ = tunnel_handle.await;
}

/// 6. mTLS Client Certificate Enforcement & StaticFiles SPA Fallback Integration Test.
///
/// Verifies:
/// - `AuthenticationMethod::ClientCert` (mTLS) rejects unauthenticated TLS clients.
/// - Authenticated mTLS clients (presenting `praeco_client.pem` signed by `relay_ca.pem`)
///   can access the `StaticFiles` service (`wrap_serve_dir`).
/// - Both direct static asset serving and SPA `fallback_to_index = true` work end-to-end.
#[tokio::test]
async fn test_mtls_client_cert_and_static_files_integration() {
    use rustls::pki_types::PrivateKeyDer;

    let tmp_dir = std::env::temp_dir().join(format!(
        "praeco_static_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("create temp static dir");
    std::fs::write(tmp_dir.join("index.html"), b"<html>SPA Index</html>").unwrap();
    std::fs::write(tmp_dir.join("hello.txt"), b"Hello Static Asset").unwrap();

    let pki = common::test_pki::TestPki::new();
    let toml_cfg = format!(
        r#"
        [[Server]]
        name = "IntegrationMtlsStaticServer"
        ip = "127.0.0.1"
        port = 8444
        protocol = "https"
        service = "StaticFiles"
        authentication = "ClientCert"

        [Server.server_certs]
        ssl_certificate = "{pub_cert}"
        ssl_certificate_key = "{pub_key}"

        [[Server.client_certs]]
        ssl_client_ca = "{relay_ca}"

        [Server.StaticFilesParams]
        root = "{root}"
        fallback_to_index = true

        [Server.AllowedPathes.GET]
        "/*" = ["^/.*$"]

        [Server.Layers]
        enabled = ["TraceId", "Inspection"]
    "#,
        pub_cert = pki.praeco_public_pem.display(),
        pub_key = pki.praeco_public_key.display(),
        relay_ca = pki.relay_ca_pem.display(),
        root = tmp_dir.display()
    );

    let server_config = parse_server_config(&toml_cfg);
    let rustls_cfg = Arc::new(build_rustls_config(&server_config).expect("build mTLS config"));
    let acceptor = tokio_rustls::TlsAcceptor::from(rustls_cfg);
    let stack = build_service_stack(&server_config).expect("build StaticFiles stack");
    let dynamic_stack = Arc::new(ArcSwap::from_pointee(stack));
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());
    let static_name = server_config.static_name.unwrap();

    // (A) Client WITHOUT client certificate must fail mTLS handshake
    {
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let srv_acceptor = acceptor.clone();
        let srv_stack = dynamic_stack.clone();
        let srv_oids = oid_mapping.clone();
        let token = CancellationToken::new();

        let srv_handle = tokio::spawn(async move {
            let peer: SocketAddr = "198.51.100.50:50001".parse().unwrap();
            serve_tls_connection(
                server_io,
                peer,
                &srv_acceptor,
                &srv_stack,
                &srv_oids,
                token,
                static_name,
            )
            .await
        });

        let no_cert_connector = build_public_tls_connector(&pki, vec![b"http/1.1".to_vec()]);
        let sni = ServerName::try_from("api.example.test".to_string()).unwrap();
        if let Ok(mut tls_stream) = no_cert_connector.connect(sni, client_io).await {
            // In TLS 1.3, client cert rejection is surfaced on the first read/write after ClientHello
            let mut buf = [0u8; 16];
            let read_res = tokio::io::AsyncReadExt::read(&mut tls_stream, &mut buf).await;
            assert!(
                read_res.is_err() || matches!(read_res, Ok(0)),
                "unauthenticated client must be rejected by mTLS server"
            );
        }
        assert!(
            srv_handle.await.unwrap().is_err(),
            "server must return Err for unauthenticated mTLS handshake"
        );
    }

    // (B) Client WITH valid client certificate (`praeco_client.pem`) succeeds
    {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let token = CancellationToken::new();
        let srv_token = token.clone();
        let srv_acceptor = acceptor.clone();
        let srv_stack = dynamic_stack.clone();
        let srv_oids = oid_mapping.clone();

        tokio::spawn(async move {
            let peer: SocketAddr = "198.51.100.51:50002".parse().unwrap();
            serve_tls_connection(
                server_io,
                peer,
                &srv_acceptor,
                &srv_stack,
                &srv_oids,
                srv_token,
                static_name,
            )
            .await
            .expect("authenticated mTLS handshake must succeed");
        });

        // Build mTLS client config presenting `praeco_client.pem`
        let mut root_store = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&pki.public_ca_pem).unwrap() {
            root_store.add(cert.unwrap()).unwrap();
        }
        let client_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(&pki.praeco_client_pem)
                .unwrap()
                .map(|c| c.unwrap())
                .collect();
        let client_key = PrivateKeyDer::from_pem_file(&pki.praeco_client_key).unwrap();

        let mut mtls_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_client_auth_cert(client_certs, client_key)
        .unwrap();
        mtls_client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mtls_connector = tokio_rustls::TlsConnector::from(Arc::new(mtls_client_cfg));

        let sni = ServerName::try_from("api.example.test".to_string()).unwrap();
        let tls_stream = mtls_connector.connect(sni, client_io).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. Fetch existing static file `/hello.txt`
        let req1 = Request::builder()
            .method(Method::GET)
            .uri("/hello.txt")
            .header("host", "api.example.test")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp1 = sender.send_request(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let bytes1 = resp1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes1[..], b"Hello Static Asset");

        // 2. Fetch non-existent SPA route `/app/profile` -> falls back to `index.html`
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("/app/profile")
            .header("host", "api.example.test")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp2 = sender.send_request(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let bytes2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes2[..], b"<html>SPA Index</html>");

        token.cancel();
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Helper to pick an ephemeral localhost port free on both TCP and UDP.
#[cfg(feature = "http3")]
async fn reserve_free_dual_stack_port() -> u16 {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
    drop(udp);
    drop(tcp);
    port
}

/// 7. Embedded Library Runner Test (`run_servers`).
///
/// Verifies that `praeco_rs::run_servers`:
/// 1. Starts enabled `[[Server]]` instances and skips `enabled = false` instances.
/// 2. Serves real TCP HTTP/1.1 requests through the assembled service stack.
/// 3. Exits cleanly when the `CancellationToken` is triggered.
#[tokio::test]
async fn test_run_servers_http_listener_and_graceful_shutdown() {
    ensure_crypto_provider();
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let toml_str = format!(
        r#"
        [[Server]]
        name = "embedded_http_echo"
        ip = "127.0.0.1"
        port = {port}
        protocol = "http"
        authentication = "None"
        service = "Echo"
        enabled = true

        [Server.AllowedPathes.GET]
        "/*" = ["^/.*$"]

        [Server.Layers]
        enabled = ["TraceId", "Inspection"]

        [[Server]]
        name = "disabled_server"
        ip = "127.0.0.1"
        port = 1
        protocol = "http"
        service = "Echo"
        enabled = false

        [Server.Layers]
        enabled = []
    "#
    );

    let mut config: Config = toml::from_str(&toml_str).expect("valid TOML");
    for srv in config.servers.iter_mut() {
        srv.finalize().expect("finalize");
    }
    let config = Arc::new(config);

    let token = CancellationToken::new();
    let runner_token = token.clone();
    let runner_handle = tokio::spawn(async move {
        run_servers(config, runner_token).await;
    });

    // Wait briefly for listener bind
    let stream = loop {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    };

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("HTTP/1.1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header("host", format!("127.0.0.1:{port}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.expect("HTTP/1.1 request");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(!body.is_empty());

    token.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(5), runner_handle)
        .await
        .expect("run_servers must shut down within timeout")
        .expect("run_servers task must not panic");
}

/// 8. Dual-Stack HTTPS (TCP HTTP/2 + UDP HTTP/3 QUIC) Integration Test (`run_dual_stack`).
///
/// Verifies that `praeco_rs::run_dual_stack` binds TCP and UDP on the same port and
/// serves both TLS 1.3 HTTP/2 requests and QUIC HTTP/3 requests through `ConnectionHandler`.
#[cfg(feature = "http3")]
#[tokio::test]
async fn test_run_dual_stack_http2_and_http3_quic_end_to_end() {
    let pki = common::test_pki::TestPki::new();
    let cert_pem = common::test_pki::TestPki::s(&pki.praeco_public_pem);
    let cert_key = common::test_pki::TestPki::s(&pki.praeco_public_key);
    let port = reserve_free_dual_stack_port().await;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let toml_str = format!(
        r#"
        [[Server]]
        name = "dual_stack_test"
        ip = "127.0.0.1"
        port = {port}
        protocol = "https"
        authentication = "None"
        service = "Echo"
        enabled = true

        [Server.server_certs]
        ssl_certificate = "{cert_pem}"
        ssl_certificate_key = "{cert_key}"

        [Server.AllowedPathes.GET]
        "/*" = ["^/.*$"]

        [Server.Layers]
        enabled = ["TraceId", "SecurityHeaders", "Inspection"]

        [Server.Layers.SecurityHeaders]
        content_security_policy = "default-src 'self'"
        strict_transport_security = "max-age=63072000; includeSubDomains"
        x_content_type_options = "nosniff"
        x_frame_options = "DENY"
    "#
    );

    let srv_cfg = parse_server_config(&toml_str);
    let tls_cfg = build_rustls_config(&srv_cfg).expect("build_rustls_config");
    let stack = build_service_stack(&srv_cfg).expect("build_service_stack");
    let dynamic_stack = Arc::new(ArcSwap::from_pointee(stack));
    let oid_mapping = Arc::new(srv_cfg.oid_mapping.clone());
    let static_name = srv_cfg.static_name.unwrap();
    let tracker = Arc::new(ConnectionTracker::new(32, 32));
    let token = CancellationToken::new();

    run_dual_stack(
        addr,
        tls_cfg,
        dynamic_stack,
        token.clone(),
        static_name,
        oid_mapping,
        tracker,
    )
    .await
    .expect("run_dual_stack must bind TCP and UDP");

    // --- Part A: TCP + TLS 1.3 + HTTP/2 ---
    let connector = build_public_tls_connector(&pki, vec![b"h2".to_vec()]);
    let tcp_stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("TCP connect to dual-stack");
    let sni = ServerName::try_from("api.example.test".to_string()).unwrap();
    let tls_stream = connector.connect(sni, tcp_stream).await.expect("TLS connect");
    assert_eq!(tls_stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .expect("H2 handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let h2_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.example.test/health")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let h2_resp = h2_sender.send_request(h2_req).await.expect("H2 request");
    assert_eq!(h2_resp.status(), StatusCode::OK);
    assert_eq!(
        h2_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let h2_body = h2_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(!h2_body.is_empty());

    // --- Part B: UDP + QUIC + HTTP/3 ---
    let mut root_store = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&pki.public_ca_pem).unwrap() {
        root_store.add(cert.unwrap()).unwrap();
    }
    let mut quic_client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(root_store)
    .with_no_client_auth();
    quic_client_tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(quic_client_tls).unwrap();
    let mut client_endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

    let quic_conn = client_endpoint
        .connect(addr, "api.example.test")
        .unwrap()
        .await
        .expect("QUIC connect");

    let (mut h3_driver, mut h3_send_req) =
        h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .expect("H3 client init");
    tokio::spawn(async move {
        let _ = futures::future::poll_fn(|cx| h3_driver.poll_close(cx)).await;
    });

    let h3_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.example.test/name")
        .body(())
        .unwrap();
    let mut h3_req_stream = h3_send_req.send_request(h3_req).await.expect("H3 send_request");
    h3_req_stream.finish().await.expect("H3 finish");
    let h3_resp = h3_req_stream.recv_response().await.expect("H3 recv_response");
    assert_eq!(h3_resp.status(), StatusCode::OK);
    assert_eq!(
        h3_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let mut h3_body = Vec::new();
    while let Some(mut chunk) = h3_req_stream.recv_data().await.expect("H3 recv_data") {
        use bytes::Buf;
        h3_body.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    assert!(!h3_body.is_empty());
    drop(h3_req_stream);

    // Coalesced HTTP/3 request targeting a different host than the QUIC SNI
    // (`api.example.test`) must return `421 Misdirected Request` (RFC 9114 §4.3.1).
    let coalesced_h3_req = Request::builder()
        .method(Method::GET)
        .uri("https://admin.example.test/coalesced")
        .body(())
        .unwrap();
    let mut coalesced_h3_stream = h3_send_req
        .send_request(coalesced_h3_req)
        .await
        .expect("H3 coalesced send_request");
    coalesced_h3_stream
        .finish()
        .await
        .expect("H3 coalesced finish");
    let coalesced_h3_resp = coalesced_h3_stream
        .recv_response()
        .await
        .expect("H3 coalesced recv_response");
    assert_eq!(coalesced_h3_resp.status(), StatusCode::MISDIRECTED_REQUEST);

    drop(coalesced_h3_stream);
    drop(h3_send_req);
    token.cancel();
    client_endpoint.close(0u32.into(), b"done");
    tokio::time::timeout(std::time::Duration::from_secs(5), client_endpoint.wait_idle())
        .await
        .expect("QUIC client endpoint must close cleanly");
}

/// End-to-End Integration Test for `RouteBackendType::Aggregate` through `build_service_stack`
/// and `RouterService`:
/// - `GET /health` reports `200 OK` when aggregate sub-target upstreams are available.
/// - `RbacLayer` (`[Server.rbac]`) rejects unprivileged callers (`403 Forbidden`)
///   before fanning out.
/// - Authorized callers trigger parallel fan-out across mixed REST targets and receive the merged
///   JSON response with Praeco's hardened response headers.
#[tokio::test]
async fn test_router_service_aggregate_route_end_to_end_with_rbac_and_health() {
    let spawn_json_backend = |body: &'static str| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let io = TokioIo::new(socket);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            hyper::service::service_fn(move |_req: hyper::Request<hyper::body::Incoming>| async move {
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from_static(body.as_bytes())))
                                        .unwrap(),
                                )
                            }),
                        )
                        .await;
                });
            }
        });
        port
    };

    let profile_port = spawn_json_backend(r#"{"name":"Alice","tier":"pro"}"#).await;
    let stats_port = spawn_json_backend(r#"{"logins":12}"#).await;

    let toml_cfg = format!(
        r#"
        [[Server]]
        name = "IntegrationAggregateServer"
        ip = "127.0.0.1"
        port = 8080
        protocol = "http"
        service = "Router"
        authentication = "None"
        oid_mapping = {{ "1" = "Admin" }}

        [Server.RouterParams]
        protocol = "http"
        authentication = "None"

        [Server.ReverseRoutes."/api/dashboard"]
        backend_type = "aggregate"
        max_request_bytes = 64

        [Server.rbac]
        "/health" = ["*"]
        "/api/dashboard" = ["Admin"]

        [[Server.ReverseRoutes."/api/dashboard".targets]]
        key = "profile"
        backend_type = "rest"
        upstreams = ["http://127.0.0.1:{profile_port}"]
        path = "/v1/profile"
        method = "GET"
        required = true

        [[Server.ReverseRoutes."/api/dashboard".targets]]
        key = "stats"
        backend_type = "rest"
        upstreams = ["http://127.0.0.1:{stats_port}"]
        path = "/v1/stats"
        method = "POST"
        required = true

        [Server.Layers]
        enabled = ["TraceId", "SecurityHeaders", "Rbac"]

        [Server.Layers.SecurityHeaders]
        content_security_policy = "default-src 'self'"
        strict_transport_security = "max-age=63072000; includeSubDomains"
        x_content_type_options = "nosniff"
        x_frame_options = "DENY"
    "#
    );

    let server_config = parse_server_config(&toml_cfg);
    let stack = build_service_stack(&server_config).expect("build_service_stack must succeed");
    let cancel_token = CancellationToken::new();
    let peer_addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());

    // Helper to send a single request with given OIDs over an in-memory duplex connection
    let send_with_oids = |oids: Vec<String>, method: Method, uri: &'static str, body: &'static [u8]| {
        let stack = stack.clone();
        let oid_mapping = oid_mapping.clone();
        let srv_token = cancel_token.clone();
        async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server_task = tokio::spawn(async move {
                let handler = ConnectionHandler::new(
                    stack,
                    peer_addr,
                    oids,
                    None,
                    None,
                    oid_mapping,
                );
                serve_http_connection(server_io, handler, srv_token).await;
            });

            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(client_io))
                    .await
                    .expect("HTTP/1.1 handshake");
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "localhost:8080")
                .body(Full::new(Bytes::from_static(body)))
                .unwrap();
            let resp = sender.send_request(req).await.expect("send request");
            let status = resp.status();
            let headers = resp.headers().clone();
            let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();

            drop(sender);
            let _ = conn_task.await;
            server_task.abort();
            (status, headers, resp_bytes)
        }
    };

    // 1. /health must report 200 OK via aggregate_targets availability check
    let (health_status, _, _) = send_with_oids(Vec::new(), Method::GET, "/health", b"").await;
    assert_eq!(health_status, StatusCode::OK);

    // 2. Unprivileged caller (no Admin OID) must be rejected with 403 Forbidden
    let (unauth_status, _, _) =
        send_with_oids(Vec::new(), Method::POST, "/api/dashboard", br#"{"stats":{"id":"1"}}"#)
            .await;
    assert_eq!(unauth_status, StatusCode::FORBIDDEN);

    // 3. Authorized Admin caller (OID "1") gets aggregated JSON + hardened headers
    let (ok_status, ok_headers, ok_body) = send_with_oids(
        vec!["1".to_string()],
        Method::POST,
        "/api/dashboard",
        br#"{"stats":{"id":"1"}}"#,
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
    assert_eq!(ok_headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(ok_headers.get("cache-control").unwrap(), "no-store");

    let parsed: serde_json::Value = serde_json::from_slice(&ok_body).unwrap();
    assert_eq!(parsed["profile"]["name"], "Alice");
    assert_eq!(parsed["stats"]["logins"], 12);

    // 4. Oversized request body (> max_request_bytes = 64) must return 413 Payload Too Large
    // even without MaxPayloadLayer enabled (M1 protection)
    let (too_large_status, _, _) = send_with_oids(
        vec!["1".to_string()],
        Method::POST,
        "/api/dashboard",
        br#"{"stats":{"padding":"012345678901234567890123456789012345678901234567890123456789"}}"#,
    )
    .await;
    assert_eq!(too_large_status, StatusCode::PAYLOAD_TOO_LARGE);

    // 5. Negative /health check: marking a single `required = true` sub-target dead while
    //    other targets remain alive must already cause GET /health to report 503 Service Unavailable.
    let route = &server_config.parsed_routes[0];
    for node in &route.aggregate_targets[0].target.upstreams {
        node.mark_dead();
    }
    let (unhealthy_status, _, _) = send_with_oids(Vec::new(), Method::GET, "/health", b"").await;
    assert_eq!(unhealthy_status, StatusCode::SERVICE_UNAVAILABLE);

    cancel_token.cancel();
}

#[tokio::test]
async fn test_build_service_stack_with_base_records_server_metrics_and_enforces_hardening() {
    ensure_crypto_provider();
    use std::sync::atomic::Ordering;

    let server_name = "CustomEmbeddedBaseStackTest";
    let mut cfg = ServerConfig {
        name: server_name.into(),
        ip: Some("127.0.0.1".into()),
        port: Some(8080),
        protocol: Protocol::Http,
        layers: Layers {
            enabled: vec!["TraceId".into(), "SecurityHeaders".into()],
            security_headers_config: Some(SecurityHeadersConfig {
                content_security_policy: "default-src 'self'".into(),
                strict_transport_security: "max-age=63072000".into(),
                x_content_type_options: "nosniff".into(),
                x_frame_options: "DENY".into(),
                ..Default::default()
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.finalize().expect("ServerConfig::finalize must succeed");
    let server_config = Arc::new(cfg);

    let custom_base = tower::service_fn(|_req: Request<SrvBody>| async move {
        let body: ServiceRespBody = Full::new(Bytes::from_static(b"custom-ok"))
            .map_err(|never| match never {})
            .boxed();
        Ok::<_, SrvError>(
            hyper::Response::builder()
                .status(StatusCode::OK)
                .body(body)
                .unwrap(),
        )
    })
    .boxed_clone_sync();

    let stack = build_service_stack_with_base(&server_config, custom_base)
        .expect("build_service_stack_with_base must succeed");
    let cancel_token = CancellationToken::new();
    let peer_addr: SocketAddr = "198.51.100.42:50000".parse().unwrap();
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());

    let metrics = ServerMetrics::for_server(server_name);
    let before_total = metrics.total_requests.load(Ordering::Relaxed);
    let before_2xx = metrics.responses_2xx.load(Ordering::Relaxed);
    let before_path_blocked = metrics.blocked_path_sanitizer.load(Ordering::Relaxed);

    let send_req = |uri: &'static str| {
        let stack = stack.clone();
        let oid_mapping = oid_mapping.clone();
        let srv_token = cancel_token.clone();
        async move {
            let (client_io, server_io) = tokio::io::duplex(32 * 1024);
            let server_task = tokio::spawn(async move {
                let handler = ConnectionHandler::new(
                    stack,
                    peer_addr,
                    Vec::new(),
                    None,
                    None,
                    oid_mapping,
                );
                serve_http_connection(server_io, handler, srv_token).await;
            });

            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(client_io))
                    .await
                    .expect("HTTP/1.1 handshake");
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            let req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header("host", "localhost:8080")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.expect("send request");
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = resp.into_body().collect().await.unwrap().to_bytes();

            drop(sender);
            let _ = conn_task.await;
            server_task.abort();
            (status, headers, body)
        }
    };

    // 1. Valid request hits custom base service, receives SecurityHeaders, and updates ServerMetrics
    let (status_ok, headers_ok, body_ok) = send_req("/v1/hello").await;
    assert_eq!(status_ok, StatusCode::OK);
    assert_eq!(body_ok, Bytes::from_static(b"custom-ok"));
    assert_eq!(
        headers_ok.get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        metrics.total_requests.load(Ordering::Relaxed),
        before_total + 1,
        "build_service_stack_with_base must record ServerMetrics::total_requests"
    );
    assert_eq!(
        metrics.responses_2xx.load(Ordering::Relaxed),
        before_2xx + 1,
        "build_service_stack_with_base must record ServerMetrics::responses_2xx"
    );

    // 2. Path traversal attempt is rejected by outer PathSanitizerLayer with 400 Bad Request
    let (status_bad, _, _) = send_req("/../secret").await;
    assert_eq!(status_bad, StatusCode::BAD_REQUEST);
    assert_eq!(
        metrics.blocked_path_sanitizer.load(Ordering::Relaxed),
        before_path_blocked + 1,
        "PathSanitizerLayer must block traversal and increment blocked_path_sanitizer"
    );

    cancel_token.cancel();
}

#[cfg(feature = "grpc")]
#[tokio::test]
async fn test_grpc_request_blocked_by_ip_filter_returns_grpc_trailers_only_status() {
    ensure_crypto_provider();
    use praeco_rs::configuration::IpFilterConfig;

    let mut cfg = ServerConfig {
        name: "GrpcIpFilterTranslationTest".into(),
        ip: Some("127.0.0.1".into()),
        port: Some(8080),
        protocol: Protocol::Http,
        layers: Layers {
            // SecurityHeaders is auto-inserted outermost before IpFilter
            enabled: vec!["IpFilter".into()],
            ip_filter_config: Some(IpFilterConfig {
                // Deliberately excludes the test peer IP 198.51.100.10
                allow_cidrs: vec!["128.0.0.1/32".into()],
                deny_cidrs: vec![],
                trust_forwarded_headers: false,
                ..Default::default()
            }),
            security_headers_config: Some(SecurityHeadersConfig::default()),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.finalize().expect("ServerConfig::finalize must succeed");
    let server_config = Arc::new(cfg);

    let custom_base = tower::service_fn(|_req: Request<SrvBody>| async move {
        let body: ServiceRespBody = Full::new(Bytes::from_static(b"unreachable"))
            .map_err(|never| match never {})
            .boxed();
        Ok::<_, SrvError>(hyper::Response::new(body))
    })
    .boxed_clone_sync();

    let stack = build_service_stack_with_base(&server_config, custom_base)
        .expect("build_service_stack_with_base must succeed");
    let cancel_token = CancellationToken::new();
    let peer_addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());

    let (client_io, server_io) = tokio::io::duplex(32 * 1024);
    let srv_token = cancel_token.clone();
    let stack_first = stack.clone();
    let server_task = tokio::spawn(async move {
        let handler = ConnectionHandler::new(
            stack_first,
            peer_addr,
            Vec::new(),
            None,
            None,
            oid_mapping,
        );
        serve_http_connection(server_io, handler, srv_token).await;
    });

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
            .await
            .expect("HTTP/2 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Send an empty 5-byte gRPC frame with content-type: application/grpc
    let req = Request::builder()
        .method(Method::POST)
        .uri("/aggregator.DashboardService/GetDashboard")
        .header("host", "localhost:8080")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
        .unwrap();

    let resp = sender.send_request(req).await.expect("send request");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        resp.headers().get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/grpc"),
        "Blocked gRPC request must receive application/grpc response content-type"
    );
    assert_eq!(
        resp.headers().get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("7"),
        "403 Forbidden must map to gRPC PERMISSION_DENIED (7)"
    );
    assert!(
        resp.headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|m| m.contains("Forbidden")),
        "grpc-message must carry Forbidden detail"
    );
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff",
        "Hardened SecurityHeaders must still be preserved"
    );
    // Verify Tonic's own Status parser recognizes the response as PermissionDenied
    let tonic_status = tonic::Status::from_header_map(resp.headers())
        .expect("Tonic must parse a gRPC Status directly from the headers");
    assert_eq!(tonic_status.code(), tonic::Code::PermissionDenied);
    assert!(tonic_status.message().contains("Forbidden"));

    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        body_bytes.is_empty(),
        "gRPC Trailers-Only error response must have an empty body (got {:?})",
        body_bytes
    );

    drop(sender);
    let _ = conn_task.await;
    server_task.abort();

    // Also verify end-to-end with a real `tonic::client::Grpc::unary` client over HTTP/2 duplex!
    let (client_io2, server_io2) = tokio::io::duplex(32 * 1024);
    let srv_token2 = cancel_token.clone();
    let oid_mapping2 = Arc::new(server_config.oid_mapping.clone());
    let server_task2 = tokio::spawn(async move {
        let handler = ConnectionHandler::new(
            stack,
            peer_addr,
            Vec::new(),
            None,
            None,
            oid_mapping2,
        );
        serve_http_connection(server_io2, handler, srv_token2).await;
    });
    let (mut sender2, conn2) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io2))
            .await
            .expect("HTTP/2 handshake 2");
    let conn_task2 = tokio::spawn(async move {
        let _ = conn2.await;
    });

    let grpc_svc = tower::service_fn(move |mut req: Request<tonic::body::Body>| {
        let pq = req
            .uri()
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| hyper::http::uri::PathAndQuery::from_static("/"));
        *req.uri_mut() = hyper::Uri::builder()
            .scheme("http")
            .authority("127.0.0.1:8080")
            .path_and_query(pq)
            .build()
            .unwrap();
        let mapped = req.map(|b| {
            b.map_err(|e| std::io::Error::other(e.to_string())).boxed_unsync()
        });
        sender2.send_request(mapped)
    });
    let mut grpc_client = tonic::client::Grpc::new(grpc_svc);
    grpc_client.ready().await.expect("grpc_client ready");
    let err = grpc_client
        .unary(
            tonic::Request::new(()),
            hyper::http::uri::PathAndQuery::from_static(
                "/aggregator.DashboardService/GetDashboard",
            ),
            tonic_prost::ProstCodec::<(), ()>::default(),
        )
        .await
        .expect_err("IpFilter-blocked gRPC unary call must return Err(tonic::Status)");
    assert_eq!(
        err.code(),
        tonic::Code::PermissionDenied,
        "Tonic client must receive PermissionDenied instead of compression-flag protocol error (got {:?})",
        err
    );
    assert!(err.message().contains("Forbidden"), "got: {:?}", err);

    drop(grpc_client);
    let _ = conn_task2.await;
    server_task2.abort();
    cancel_token.cancel();
}

#[tokio::test]
async fn test_router_header_policy_and_credential_stripping_end_to_end() {
    use hyper::header;
    use tokio::sync::Mutex;

    ensure_crypto_provider();

    let spawn_capture_upstream = || async {
        let captured: Arc<Mutex<Vec<hyper::HeaderMap>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let captured = captured_clone.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let captured = captured.clone();
                        async move {
                            captured.lock().await.push(req.headers().clone());
                            Ok::<_, hyper::Error>(hyper::Response::new(Full::new(Bytes::from_static(
                                b"{\"ok\":true}",
                            ))))
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
                });
            }
        });
        (port, captured)
    };

    let (default_port, default_captured) = spawn_capture_upstream().await;
    let (custom_port, custom_captured) = spawn_capture_upstream().await;

    let toml_cfg = format!(
        r#"
        [[Server]]
        name = "HeaderPolicyRouter"
        ip = "127.0.0.1"
        port = 8080
        protocol = "http"
        service = "Router"
        authentication = "None"

        [Server.RouterParams]
        protocol = "http"
        authentication = "None"

        [Server.ReverseRoutes."/strict"]
        upstreams = ["http://127.0.0.1:{default_port}"]

        [Server.ReverseRoutes."/selective"]
        upstreams = ["http://127.0.0.1:{custom_port}"]
        forward_authorization = true
        strip_cookie_names = ["admin-jwt"]
        forward_headers = ["x-request-id"]

        [Server.Layers]
        enabled = ["TraceId"]
    "#
    );

    let server_config = parse_server_config(&toml_cfg);
    let stack = build_service_stack(&server_config).expect("build_service_stack must succeed");
    let cancel_token = CancellationToken::new();
    let peer_addr: SocketAddr = "198.51.100.77:51000".parse().unwrap();
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());

    let send_req = |uri: &'static str| {
        let stack = stack.clone();
        let oid_mapping = oid_mapping.clone();
        let srv_token = cancel_token.clone();
        async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server_task = tokio::spawn(async move {
                let handler = ConnectionHandler::new(
                    stack,
                    peer_addr,
                    Vec::new(),
                    None,
                    None,
                    oid_mapping,
                );
                serve_http_connection(server_io, handler, srv_token).await;
            });

            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(client_io))
                    .await
                    .expect("HTTP/1.1 handshake");
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            let req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::HOST, "gateway.example")
                .header(header::AUTHORIZATION, "Bearer secret-client-token")
                .header(header::COOKIE, "admin-jwt=secret-jwt; app_sid=42")
                .header("x-request-id", "req-007")
                .header("x-unallowed-custom", "drop-me")
                .header("x-forwarded-user", "spoofed-admin")
                .header("remote-user", "spoofed-root")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = sender.send_request(req).await.expect("send request");
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = resp.into_body().collect().await.unwrap();

            drop(sender);
            let _ = conn_task.await;
            server_task.abort();
        }
    };

    // 1. Default route: Authorization, Cookie, and spoofed identity headers must be stripped.
    send_req("/strict/items").await;
    let strict_hdrs = default_captured.lock().await.pop().unwrap();
    assert!(!strict_hdrs.contains_key(header::AUTHORIZATION));
    assert!(!strict_hdrs.contains_key(header::COOKIE));
    assert!(!strict_hdrs.contains_key("x-forwarded-user"));
    assert!(!strict_hdrs.contains_key("remote-user"));
    assert_eq!(strict_hdrs.get("x-request-id").unwrap(), "req-007");
    assert_eq!(strict_hdrs.get("x-unallowed-custom").unwrap(), "drop-me");
    assert_eq!(strict_hdrs.get("x-real-ip").unwrap(), "198.51.100.77");

    // 2. Selective route: Authorization allowed, admin-jwt cookie stripped while app_sid preserved,
    //    forward_headers allowlist preserves x-request-id and drops x-unallowed-custom.
    send_req("/selective/items").await;
    let sel_hdrs = custom_captured.lock().await.pop().unwrap();
    assert_eq!(
        sel_hdrs.get(header::AUTHORIZATION).unwrap(),
        "Bearer secret-client-token"
    );
    assert_eq!(sel_hdrs.get(header::COOKIE).unwrap(), "app_sid=42");
    assert_eq!(sel_hdrs.get("x-request-id").unwrap(), "req-007");
    assert!(!sel_hdrs.contains_key("x-unallowed-custom"));
    assert!(!sel_hdrs.contains_key("x-forwarded-user"));
    assert!(!sel_hdrs.contains_key("remote-user"));
    assert_eq!(sel_hdrs.get("x-real-ip").unwrap(), "198.51.100.77");

    cancel_token.cancel();
}

/// 13. Hot-Reload (`Q2-01` / `Q-02` / `Q-09`): `ArcSwap` stack swap updates `JwtAuthLayer`
///     (`oid_mapping`), `InspectionLayer` (`AllowedPathes`), and inner services on an active handler.
#[tokio::test]
async fn test_dynamic_stack_hot_reload_updates_jwt_oid_mapping_and_inspection()
-> Result<(), Box<dyn std::error::Error>> {
    use http_body_util::combinators::BoxBody;
    use praeco_rs::configuration::RoleVec;

    const TEST_PRIV_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/IrnOV6maFjmtsjchLt6\n-----END PRIVATE KEY-----\n";
    const TEST_PUB_KEY: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAk2Zye1IFLZDkM9awuejFhYgrETKpGldlqBFSGOEM/os=\n-----END PUBLIC KEY-----\n";

    let pki = common::test_pki::TestPki::new();
    let pki_dir = pki
        .public_ca_pem
        .parent()
        .ok_or("TestPki missing temp parent directory")?;
    let jwt_pub_path = pki_dir.join("hot_reload_jwt_pub.pem");
    std::fs::write(&jwt_pub_path, TEST_PUB_KEY)?;

    let role_echo = || {
        tower::service_fn(|req: Request<SrvBody>| async move {
            let roles = req
                .extensions()
                .get::<Arc<RoleVec<6>>>()
                .map(|r| {
                    r.iter()
                        .map(|role| role.0.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            let body: BoxBody<Bytes, SrvError> =
                Full::new(Bytes::from(roles)).map_err(SrvError::from).boxed();
            Ok::<_, SrvError>(hyper::Response::new(body))
        })
        .boxed_clone_sync()
    };

    let make_cfg = |oid_role: &str, allowed_prefix: &str, allowed_regex: &str| {
        let toml_str = format!(
            r#"
            [[Server]]
            name = "HotReloadJwtInspectionTest"
            ip = "127.0.0.1"
            port = 8443
            protocol = "http"
            service = "Echo"
            authentication = "None"

            [Server.oid_mapping]
            "9" = "{oid_role}"

            [Server.AllowedPathes.GET]
            "{allowed_prefix}" = ["{allowed_regex}"]

            [Server.Layers]
            enabled = ["JwtAuth", "Inspection"]

            [Server.Layers.JWT]
            jwt_public_keys = ["{jwt_pub}"]
            expected_issuer = "hot-reload-idp"
            expected_audience = "hot-reload-api"
            "#,
            jwt_pub = jwt_pub_path.display(),
        );
        parse_server_config(&toml_str)
    };

    let cfg_v1 = make_cfg("Viewer", "/v1/*", "^/v1/[a-z]+$");
    let stack_v1 = build_service_stack_with_base(&cfg_v1, role_echo())?;
    let dynamic_stack = Arc::new(ArcSwap::from_pointee(stack_v1));

    let addr: SocketAddr = "127.0.0.1:4242".parse()?;
    let handler = ConnectionHandler::with_dynamic_stack(
        Arc::clone(&dynamic_stack),
        addr,
        Vec::new(),
        None,
        None,
        Arc::new(cfg_v1.oid_mapping.clone()),
    );

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let enc_key = jsonwebtoken::EncodingKey::from_ed_pem(TEST_PRIV_KEY.as_bytes())?;
    let claims = common::Claims::new("alice", "hot-reload-idp", now + 3600)
        .with_audience("hot-reload-api")
        .with_oids(["9"])
        .with_jti("hot-reload-jti-1");
    let token = common::sign_jwt(&claims, &enc_key)?;

    // Before reload: /v1/items succeeds with role "Viewer"; /v2/items blocked by InspectionLayer.
    let req_v1_before = Request::builder()
        .method(Method::GET)
        .uri("/v1/items")
        .header("Authorization", format!("Bearer {token}"))
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    let resp_v1_before = handler.clone().handle(req_v1_before).await?;
    assert_eq!(resp_v1_before.status(), StatusCode::OK);
    let body_v1_before = resp_v1_before.into_body().collect().await?.to_bytes();
    assert_eq!(&body_v1_before[..], b"Viewer");

    let req_v2_before = Request::builder()
        .method(Method::GET)
        .uri("/v2/items")
        .header("Authorization", format!("Bearer {token}"))
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    let resp_v2_before = handler.clone().handle(req_v2_before).await?;
    assert_eq!(resp_v2_before.status(), StatusCode::FORBIDDEN);

    // Hot-reload stack: change oid_mapping "9" -> "Admin" and AllowedPathes -> /v2/*
    let cfg_v2 = make_cfg("Admin", "/v2/*", "^/v2/[a-z]+$");
    let stack_v2 = build_service_stack_with_base(&cfg_v2, role_echo())?;
    dynamic_stack.store(Arc::new(stack_v2));

    // After reload on the same ConnectionHandler: /v1/items is rejected, /v2/items yields "Admin".
    let req_v1_after = Request::builder()
        .method(Method::GET)
        .uri("/v1/items")
        .header("Authorization", format!("Bearer {token}"))
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    let resp_v1_after = handler.clone().handle(req_v1_after).await?;
    assert_eq!(resp_v1_after.status(), StatusCode::FORBIDDEN);

    let req_v2_after = Request::builder()
        .method(Method::GET)
        .uri("/v2/items")
        .header("Authorization", format!("Bearer {token}"))
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    let resp_v2_after = handler.handle(req_v2_after).await?;
    assert_eq!(resp_v2_after.status(), StatusCode::OK);
    let body_v2_after = resp_v2_after.into_body().collect().await?.to_bytes();
    assert_eq!(&body_v2_after[..], b"Admin");

    Ok(())
}

/// 14. End-to-End Router `S2-04`: `MaxPayloadLayer` rejects disguised chunked `application/grpc`
///     bodies exceeding `max_bytes` on REST routes while allowing multi-frame streams on `grpc_passthrough`.
#[tokio::test]
async fn test_router_max_payload_blocks_disguised_grpc_on_rest_but_allows_grpc_passthrough()
-> Result<(), Box<dyn std::error::Error>> {
    use hyper_util::server::conn::auto;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = listener.local_addr()?.port();
    let cancel_token = CancellationToken::new();
    let upstream_cancel = cancel_token.clone();

    tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = upstream_cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, _)) = accept_res else {
                break;
            };
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let collected = req.into_body().collect().await;
                    match collected {
                        Ok(body) => Ok::<_, hyper::Error>(hyper::Response::new(Full::new(
                            Bytes::from(format!("ok:{}", body.to_bytes().len())),
                        ))),
                        Err(e) => Err(e),
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let toml_cfg = format!(
        r#"
        [[Server]]
        name = "MixedRouterMaxPayloadTest"
        ip = "127.0.0.1"
        port = 8080
        protocol = "http"
        service = "Router"
        authentication = "None"

        [Server.RouterParams]
        protocol = "http"
        authentication = "None"

        [Server.ReverseRoutes."/api"]
        upstreams = ["http://127.0.0.1:{upstream_port}"]
        backend_type = "rest"

        [Server.ReverseRoutes."/grpc.Echo"]
        upstreams = ["http://127.0.0.1:{upstream_port}"]
        backend_type = "grpc_passthrough"

        [Server.Layers]
        enabled = ["MaxPayload"]

        [Server.Layers.MaxPayload]
        max_bytes = 25
    "#
    );

    let server_config = parse_server_config(&toml_cfg);
    let stack = build_service_stack(&server_config)?;
    let peer_addr: SocketAddr = "198.51.100.88:52000".parse()?;
    let oid_mapping = Arc::new(server_config.oid_mapping.clone());

    let mut framed_payload = Vec::new();
    for b in *b"AB" {
        framed_payload.push(0x00);
        framed_payload.extend_from_slice(&(15u32).to_be_bytes());
        framed_payload.extend_from_slice(&[b; 15]);
    }

    let send_chunked = |uri: &'static str, use_h2: bool| {
        let stack = stack.clone();
        let oid_mapping = oid_mapping.clone();
        let srv_token = cancel_token.clone();
        let payload = framed_payload.clone();
        async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server_task = tokio::spawn(async move {
                let handler = ConnectionHandler::new(
                    stack,
                    peer_addr,
                    Vec::new(),
                    None,
                    None,
                    oid_mapping,
                );
                serve_http_connection(server_io, handler, srv_token).await;
            });

            let (tx, rx) =
                tokio::sync::mpsc::channel::<Result<hyper::body::Frame<Bytes>, std::convert::Infallible>>(2);
            struct ChanBody {
                rx: tokio::sync::mpsc::Receiver<
                    Result<hyper::body::Frame<Bytes>, std::convert::Infallible>,
                >,
            }
            impl hyper::body::Body for ChanBody {
                type Data = Bytes;
                type Error = std::convert::Infallible;
                fn poll_frame(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> std::task::Poll<
                    Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>,
                > {
                    self.rx.poll_recv(cx)
                }
            }
            tx.send(Ok(hyper::body::Frame::data(Bytes::from(payload))))
                .await?;
            drop(tx);

            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(hyper::header::HOST, "gateway.example")
                .header(hyper::header::CONTENT_TYPE, "application/grpc")
                .body(ChanBody { rx })?;

            let resp = if use_h2 {
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                        .await?;
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let resp = sender.send_request(req).await?;
                drop(sender);
                let _ = conn_task.await;
                resp
            } else {
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(client_io)).await?;
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let resp = sender.send_request(req).await?;
                drop(sender);
                let _ = conn_task.await;
                resp
            };

            let status = resp.status();
            let _ = resp.into_body().collect().await;
            server_task.abort();
            Ok::<_, Box<dyn std::error::Error>>(status)
        }
    };

    assert_eq!(send_chunked("/api/upload", false).await?, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(send_chunked("/grpc.Echo/Stream", true).await?, StatusCode::OK);

    cancel_token.cancel();
    Ok(())
}

async fn spawn_mock_http_backend(
    handler: impl Fn(u16, String) -> (StatusCode, String) + Send + Sync + 'static,
) -> Result<(SocketAddr, CancellationToken), Box<dyn std::error::Error>> {
    use hyper::service::service_fn;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let cancel_clone = cancel.clone();
    let handler = Arc::new(handler);
    let req_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_clone.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let h = Arc::clone(&handler);
                    let cnt = Arc::clone(&req_counter);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let h_inner = Arc::clone(&h);
                            let n = cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                            let path = req.uri().path().to_string();
                            async move {
                                let (status, body) = h_inner(n as u16, path);
                                Ok::<_, hyper::Error>(
                                    hyper::Response::builder()
                                        .status(status)
                                        .header(hyper::header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(body)))
                                        .expect("valid mock response"),
                                )
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok((addr, cancel))
}

#[tokio::test]
async fn test_cross_server_shared_cache_and_rbac_layer_ordering()
-> Result<(), Box<dyn std::error::Error>> {
    use praeco_rs::configuration::{RoleVec, UserRole};
    use tower::ServiceExt;

    ensure_crypto_provider();
    let backend_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let backend_hits_ref = Arc::clone(&backend_hits);
    let (backend_addr, cancel_backend) = spawn_mock_http_backend(move |_n, path| {
        let count = backend_hits_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        (StatusCode::OK, format!(r#"{{"path":"{path}","hit":{count}}}"#))
    })
    .await?;

    let toml_cfg = format!(
        r#"
        [[Server]]
        name = "it_cache_srv_public"
        ip = "127.0.0.1"
        port = 18081
        protocol = "http"
        authentication = "None"
        service = "Router"

        [Server.Layers]
        enabled = ["Rbac", "Compression", "Cache"]

        [Server.rbac]
        "GET /catalog/*" = ["*"]

        [Server.Layers.Cache.rules."/catalog/*"]
        ttl_seconds = 60
        scope = "public"
        namespace = "it_shared_catalog_ns"
        expose_cache_header = true

        [Server.ReverseRoutes."/"]
        upstreams = ["http://{backend_addr}"]
        backend_type = "rest"

        [Server.RouterParams]
        protocol = "http"
        authentication = "None"

        [[Server]]
        name = "it_cache_srv_admin"
        ip = "127.0.0.1"
        port = 18082
        protocol = "http"
        authentication = "None"
        service = "Router"

        [Server.Layers]
        enabled = ["Rbac", "Compression", "Cache"]

        [Server.rbac]
        "GET /catalog/*" = ["Admin"]

        [Server.Layers.Cache.rules."/catalog/*"]
        ttl_seconds = 60
        scope = "public"
        namespace = "it_shared_catalog_ns"
        expose_cache_header = true

        [Server.ReverseRoutes."/"]
        upstreams = ["http://{backend_addr}"]
        backend_type = "rest"

        [Server.RouterParams]
        protocol = "http"
        authentication = "None"
        "#
    );

    let mut config: Config = toml::from_str(&toml_cfg)?;
    for srv in config.servers.iter_mut() {
        srv.finalize()?;
    }

    let srv_public = Arc::new(config.servers[0].clone());
    let srv_admin = Arc::new(config.servers[1].clone());

    let stack_public = build_service_stack(&srv_public)?;
    let stack_admin = build_service_stack(&srv_admin)?;

    // 1. Server A populates the shared cache namespace
    let req_a = Request::builder()
        .method(Method::GET)
        .uri("/catalog/books")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    let resp_a = stack_public.clone().oneshot(req_a).await?;
    assert_eq!(resp_a.status(), StatusCode::OK);
    assert_eq!(resp_a.headers().get("x-praeco-cache").unwrap(), "MISS");
    let body_a = resp_a.into_body().collect().await?.to_bytes();
    assert_eq!(&body_a[..], br#"{"path":"/catalog/books","hit":1}"#);
    assert_eq!(backend_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 2. Server B without Admin role is blocked by RbacLayer BEFORE CacheLayer
    let req_b_unauth = Request::builder()
        .method(Method::GET)
        .uri("/catalog/books")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    let resp_b_unauth = stack_admin.clone().oneshot(req_b_unauth).await?;
    assert_eq!(resp_b_unauth.status(), StatusCode::FORBIDDEN);

    // 3. Server B with Admin role gets a HIT from Server A's cached response (no extra backend call)
    let mut req_b_auth = Request::builder()
        .method(Method::GET)
        .uri("/catalog/books")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    req_b_auth
        .extensions_mut()
        .insert(Arc::new(RoleVec::<6>::from_iter([UserRole("Admin".into())])));
    let resp_b_auth = stack_admin.clone().oneshot(req_b_auth).await?;
    assert_eq!(resp_b_auth.status(), StatusCode::OK);
    assert_eq!(resp_b_auth.headers().get("x-praeco-cache").unwrap(), "HIT");
    let body_b = resp_b_auth.into_body().collect().await?.to_bytes();
    assert_eq!(&body_b[..], br#"{"path":"/catalog/books","hit":1}"#);
    assert_eq!(backend_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    cancel_backend.cancel();
    Ok(())
}

#[tokio::test]
async fn test_aggregate_degraded_response_bypasses_cache_via_cache_bypass()
-> Result<(), Box<dyn std::error::Error>> {
    use tower::ServiceExt;

    ensure_crypto_provider();
    let (user_addr, cancel_user) =
        spawn_mock_http_backend(|_n, _path| (StatusCode::OK, r#"{"name":"alice"}"#.to_string()))
            .await?;

    let notes_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let notes_calls_ref = Arc::clone(&notes_calls);
    let (notes_addr, cancel_notes) = spawn_mock_http_backend(move |_n, _path| {
        let count = notes_calls_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if count == 1 {
            (StatusCode::INTERNAL_SERVER_ERROR, "boom".to_string())
        } else {
            (StatusCode::OK, r#"{"items":["ok"]}"#.to_string())
        }
    })
    .await?;

    let toml_cfg = format!(
        r#"
        [[Server]]
        name = "it_agg_cache_srv"
        ip = "127.0.0.1"
        port = 18083
        protocol = "http"
        authentication = "None"
        service = "Router"

        [Server.Layers]
        enabled = ["Cache"]

        [Server.Layers.Cache.rules."/dashboard"]
        ttl_seconds = 60
        scope = "public"
        namespace = "it_agg_bypass_ns"
        expose_cache_header = true

        [Server.ReverseRoutes."/dashboard"]
        backend_type = "aggregate"

        [[Server.ReverseRoutes."/dashboard".targets]]
        key = "user"
        backend_type = "rest"
        upstreams = ["http://{user_addr}"]
        path = "/user"
        method = "GET"
        required = true

        [[Server.ReverseRoutes."/dashboard".targets]]
        key = "notes"
        backend_type = "rest"
        upstreams = ["http://{notes_addr}"]
        path = "/notes"
        method = "GET"
        required = false

        [Server.RouterParams]
        protocol = "http"
        authentication = "None"
        "#
    );

    let srv = parse_server_config(&toml_cfg);
    let stack = build_service_stack(&srv)?;

    // 1. First request has optional failure (_errors) -> CacheBypass -> BYPASS (not cached)
    let r1 = stack
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/dashboard")
                .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?,
        )
        .await?;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.headers().get("x-praeco-cache").unwrap(), "BYPASS");
    let b1 = String::from_utf8(r1.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(b1.contains("\"_errors\""));

    // 2. Second request succeeds cleanly -> MISS (stored in cache)
    let r2 = stack
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/dashboard")
                .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?,
        )
        .await?;
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.headers().get("x-praeco-cache").unwrap(), "MISS");
    let b2 = String::from_utf8(r2.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(!b2.contains("\"_errors\""));
    assert!(b2.contains(r#""items":["ok"]"#));

    // 3. Third request hits cache cleanly
    let r3 = stack
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/dashboard")
                .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?,
        )
        .await?;
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(r3.headers().get("x-praeco-cache").unwrap(), "HIT");
    assert_eq!(notes_calls.load(std::sync::atomic::Ordering::SeqCst), 2);

    cancel_user.cancel();
    cancel_notes.cancel();
    Ok(())
}

/// Verifies RFC 9113 §8.3.1 / §9.1.2 `421 Misdirected Request` across HTTP/2 and HTTP/1.1 TLS:
/// When a client negotiates TLS SNI for one domain (e.g. `idp.example.test`) on a
/// multi-SAN certificate and sends a coalesced HTTP request for another domain (e.g.
/// `admin.example.test`), Praeco responds with `421 Misdirected Request` before
/// `InspectionLayer` would reject the foreign path with `403 Forbidden`, while matching requests
/// (including case-insensitive, trailing-dot, and `:port` variants) continue succeeding.
#[tokio::test]
async fn test_tls_http2_and_http1_connection_coalescing_returns_421_misdirected_request() {
    let pki = common::test_pki::TestPki::new();
    let idp_toml = format!(
        r#"
        [[Server]]
        name = "CoalescingIdpServer"
        ip = "127.0.0.1"
        port = 8443
        protocol = "https"
        service = "Echo"
        authentication = "None"

        [Server.server_certs]
        ssl_certificate = "{pub_cert}"
        ssl_certificate_key = "{pub_key}"

        [Server.AllowedPathes.GET]
        "/name" = ["^/name$"]

        [Server.Layers]
        enabled = ["TraceId", "Inspection"]
    "#,
        pub_cert = pki.praeco_public_pem.display(),
        pub_key = pki.praeco_public_key.display(),
    );

    let cfg = parse_server_config(&idp_toml);
    let rustls_cfg = Arc::new(build_rustls_config(&cfg).expect("build_rustls_config"));
    let acceptor = tokio_rustls::TlsAcceptor::from(rustls_cfg);
    let dynamic_stack = Arc::new(ArcSwap::from_pointee(
        build_service_stack(&cfg).expect("build_service_stack"),
    ));
    let oid_mapping = Arc::new(cfg.oid_mapping.clone());
    let static_name = cfg.static_name.unwrap();

    // --- Part A: HTTP/2 coalescing over multi-SAN TLS ---
    {
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let token = CancellationToken::new();
        let srv_token = token.clone();
        let srv_acceptor = acceptor.clone();
        let srv_stack = dynamic_stack.clone();
        let srv_oids = oid_mapping.clone();

        tokio::spawn(async move {
            let peer: SocketAddr = "198.51.100.10:55560".parse().unwrap();
            let _ = serve_tls_connection(
                server_io,
                peer,
                &srv_acceptor,
                &srv_stack,
                &srv_oids,
                srv_token,
                static_name,
            )
            .await;
        });

        let connector = build_public_tls_connector(&pki, vec![b"h2".to_vec()]);
        let sni = ServerName::try_from("idp.example.test".to_string()).unwrap();
        let tls_client = connector
            .connect(sni, client_io)
            .await
            .expect("TLS H2 connect");
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_client))
                .await
                .expect("H2 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let ok_req = Request::builder()
            .method(Method::GET)
            .uri("https://idp.example.test/name")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let ok_resp = sender.send_request(ok_req).await.unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);

        let norm_req = Request::builder()
            .method(Method::GET)
            .uri("https://IDP.EXAMPLE.TEST.:443/name")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let norm_resp = sender.send_request(norm_req).await.unwrap();
        assert_eq!(norm_resp.status(), StatusCode::OK);

        // Same-SNI disallowed path hits InspectionLayer -> 403 Forbidden
        let same_host_forbidden_req = Request::builder()
            .method(Method::GET)
            .uri("https://idp.example.test/admin")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let same_host_forbidden_resp = sender.send_request(same_host_forbidden_req).await.unwrap();
        assert_eq!(same_host_forbidden_resp.status(), StatusCode::FORBIDDEN);

        // Coalesced foreign-host request hits SNI check first -> 421 Misdirected Request
        let coalesced_req = Request::builder()
            .method(Method::GET)
            .uri("https://admin.example.test/admin")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let coalesced_resp = sender.send_request(coalesced_req).await.unwrap();
        assert_eq!(coalesced_resp.status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(
            coalesced_resp
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let coalesced_body = coalesced_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&coalesced_body[..], b"Misdirected Request");

        let followup_req = Request::builder()
            .method(Method::GET)
            .uri("https://idp.example.test/name")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let followup_resp = sender.send_request(followup_req).await.unwrap();
        assert_eq!(followup_resp.status(), StatusCode::OK);

        token.cancel();
    }

    // --- Part B: HTTP/1.1 TLS Host mismatch & conflicting Host vs URI authority ---
    {
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let token = CancellationToken::new();
        let srv_token = token.clone();
        let srv_acceptor = acceptor;
        let srv_stack = dynamic_stack;
        let srv_oids = oid_mapping;

        tokio::spawn(async move {
            let peer: SocketAddr = "198.51.100.10:55561".parse().unwrap();
            let _ = serve_tls_connection(
                server_io,
                peer,
                &srv_acceptor,
                &srv_stack,
                &srv_oids,
                srv_token,
                static_name,
            )
            .await;
        });

        let connector = build_public_tls_connector(&pki, vec![b"http/1.1".to_vec()]);
        let sni = ServerName::try_from("idp.example.test".to_string()).unwrap();
        let tls_client = connector
            .connect(sni, client_io)
            .await
            .expect("TLS H1 connect");
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls_client))
                .await
                .expect("H1 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mismatch_req = Request::builder()
            .method(Method::GET)
            .uri("/admin")
            .header("host", "admin.example.test")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mismatch_resp = sender.send_request(mismatch_req).await.unwrap();
        assert_eq!(mismatch_resp.status(), StatusCode::MISDIRECTED_REQUEST);

        let conflict_req = Request::builder()
            .method(Method::GET)
            .uri("https://idp.example.test/name")
            .header("host", "admin.example.test")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let conflict_resp = sender.send_request(conflict_req).await.unwrap();
        assert_eq!(conflict_resp.status(), StatusCode::MISDIRECTED_REQUEST);

        let ok_req = Request::builder()
            .method(Method::GET)
            .uri("/name")
            .header("host", "idp.example.test:443")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let ok_resp = sender.send_request(ok_req).await.unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);

        token.cancel();
    }
}

/// Full-Stack Multi-Node L1+L2 Integration Test over `tokio::io::duplex` (L2Cache.md Abschnitt 10.6):
/// - Independent Praeco stacks (`TraceId` + `Compression` + `Cache` + custom `base_service`)
///   with separate L1 caches sharing one `InMemoryL2Cluster`.
/// - Verifies HTTP/1.1 (`gzip`) and HTTP/2 (`br`) `MISS -> HIT-L2 -> HIT` with zero-copy
///   precompression warmup and `Vary`/`Content-Encoding` fidelity.
/// - Verifies HTTP/2 Unary `application/grpc` and `application/grpc-web+proto` over L2 with
///   preserved trailers (`grpc-status: 0`) and strict exclusion of HTTP compression (`G-02`).
#[cfg(feature = "cache-l2-dragonfly")]
#[tokio::test]
async fn test_full_stack_l2_duplex_compression_http1_http2_grpc_and_grpc_web()
-> Result<(), Box<dyn std::error::Error>> {
    use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder};
    use hyper::Response;
    use hyper::body::Frame;
    use praeco_rs::{
        BoxCloneSyncServiceExt, BoxedCloneService, ServiceRespBody, SharedResponseCache, SrvBody,
        SrvError, build_service_stack_with_base_and_cache,
        configuration::GlobalCacheConfig,
        middleware::{InMemoryL2Cluster, L2CacheBackend},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;

    ensure_crypto_provider();
    let cluster = InMemoryL2Cluster::new();
    let mut global_cfg = GlobalCacheConfig::default();
    global_cfg.enabled = true;
    global_cfg.max_bytes = 4 * 1024 * 1024;
    global_cfg.default_ttl_seconds = 60;
    global_cfg.max_entry_bytes = 1024 * 1024;
    global_cfg.max_request_body_bytes = 64 * 1024;
    global_cfg.respect_cache_control = true;
    global_cfg.expose_cache_header = true;

    let node_a_handle = std::sync::Arc::new(std::sync::OnceLock::new());
    let cluster_a = Arc::clone(&cluster);
    let handle_a_ref = Arc::clone(&node_a_handle);
    let cache_a = SharedResponseCache::new_with_l2_factory(global_cfg.clone(), move |on_inv| {
        let backend = cluster_a.connect_node(
            "duplex_l2",
            std::time::Duration::from_secs(30),
            std::time::Duration::from_millis(200),
            64,
            4 * 1024 * 1024,
            on_inv,
        );
        let _ = handle_a_ref.set(Arc::clone(&backend));
        backend as Arc<dyn L2CacheBackend>
    });

    let cache_b = SharedResponseCache::new_with_l2_factory(global_cfg, move |on_inv| {
        cluster.connect_node(
            "duplex_l2",
            std::time::Duration::from_secs(30),
            std::time::Duration::from_millis(200),
            64,
            4 * 1024 * 1024,
            on_inv,
        ) as Arc<dyn L2CacheBackend>
    });
    let node_a = node_a_handle.get().expect("node A handle captured");

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let catalog_payload = serde_json::json!({
        "catalog": vec!["praeco-l2-item"; 64],
    })
    .to_string();
    let expected_catalog_bytes = Bytes::from(catalog_payload.into_bytes());

    let make_base = |hits: Arc<AtomicUsize>, catalog: Bytes| -> BoxedCloneService {
        tower::service_fn(move |req: Request<SrvBody>| {
            let hits = Arc::clone(&hits);
            let catalog = catalog.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let path = req.uri().path().to_string();
                let _req_body = req.into_body().collect().await.unwrap().to_bytes();
                match path.as_str() {
                    "/api/catalog" => Ok::<Response<ServiceRespBody>, SrvError>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(hyper::header::CONTENT_TYPE, "application/json")
                            .body(Full::new(catalog).map_err(SrvError::from).boxed())
                            .unwrap(),
                    ),
                    "/chat.ChatService/GetItems" => {
                        let mut frame = Vec::with_capacity(13);
                        frame.push(0);
                        frame.extend_from_slice(&8u32.to_be_bytes());
                        frame.extend_from_slice(b"grpc-ok!");
                        let mut trailers = hyper::HeaderMap::new();
                        trailers.insert("grpc-status", hyper::header::HeaderValue::from_static("0"));
                        trailers.insert("x-grpc-tag", hyper::header::HeaderValue::from_static("ok"));
                        let stream = futures_util::stream::iter(vec![
                            Ok::<_, SrvError>(Frame::data(Bytes::from(frame))),
                            Ok::<_, SrvError>(Frame::trailers(trailers)),
                        ]);
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(hyper::header::CONTENT_TYPE, "application/grpc")
                            .body(http_body_util::StreamBody::new(stream).boxed())
                            .unwrap())
                    }
                    "/rpc/GrpcWebItems" => {
                        let mut frame = Vec::new();
                        frame.push(0x00);
                        frame.extend_from_slice(&4u32.to_be_bytes());
                        frame.extend_from_slice(b"web!");
                        let tr = b"grpc-status: 0\r\n";
                        frame.push(0x80);
                        frame.extend_from_slice(&(tr.len() as u32).to_be_bytes());
                        frame.extend_from_slice(tr);
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(hyper::header::CONTENT_TYPE, "application/grpc-web+proto")
                            .body(Full::new(Bytes::from(frame)).map_err(SrvError::from).boxed())
                            .unwrap())
                    }
                    _ => Ok(Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())
                        .unwrap()),
                }
            }
        })
        .boxed_clone_sync()
    };

    let make_cfg = |name: &str| -> Arc<ServerConfig> {
        parse_server_config(&format!(
            r#"
            [[Server]]
            name = "{name}"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Echo"
            authentication = "None"

            [Server.Layers]
            enabled = ["TraceId", "Compression", "Cache"]

            [Server.Layers.Cache]
            namespace = "duplex_l2_ns"

            [Server.Layers.Cache.rules."/api/catalog"]
            ttl_seconds = 60
            scope = "public"
            vary_headers = ["accept-language"]

            [Server.Layers.Cache.rules."POST /chat.ChatService/GetItems"]
            ttl_seconds = 60
            scope = "public"

            [Server.Layers.Cache.rules."POST /rpc/GrpcWebItems"]
            ttl_seconds = 60
            scope = "public"
        "#
        ))
    };

    let cfg_a = make_cfg("duplex_node_a");
    let cfg_b = make_cfg("duplex_node_b");
    let stack_a = build_service_stack_with_base_and_cache(
        &cfg_a,
        make_base(Arc::clone(&upstream_hits), expected_catalog_bytes.clone()),
        cache_a,
    )?;
    let stack_b = build_service_stack_with_base_and_cache(
        &cfg_b,
        make_base(Arc::clone(&upstream_hits), expected_catalog_bytes.clone()),
        cache_b,
    )?;

    let oids = Arc::new(cfg_a.oid_mapping.clone());
    let peer: SocketAddr = "127.0.0.1:41000".parse()?;
    let cancel = CancellationToken::new();

    let send_h1 = |stack: BoxedCloneService, req: Request<Full<Bytes>>| {
        let oids = Arc::clone(&oids);
        let tok = cancel.clone();
        async move {
            let (client_io, server_io) = tokio::io::duplex(128 * 1024);
            let h = ConnectionHandler::new(stack, peer, vec![], None, None, oids);
            let srv_task = tokio::spawn(serve_http_connection(server_io, h, tok));
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(client_io)).await?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = sender.send_request(req).await?;
            let (parts, body) = resp.into_parts();
            let col = body.collect().await?;
            let bytes = col.to_bytes();
            drop(sender);
            let _ = conn_task.await;
            srv_task.abort();
            Ok::<_, Box<dyn std::error::Error>>((parts, bytes))
        }
    };

    let send_h2 = |stack: BoxedCloneService, req: Request<Full<Bytes>>| {
        let oids = Arc::clone(&oids);
        let tok = cancel.clone();
        async move {
            let (client_io, server_io) = tokio::io::duplex(128 * 1024);
            let h = ConnectionHandler::new(stack, peer, vec![], None, None, oids);
            let srv_task = tokio::spawn(serve_http_connection(server_io, h, tok));
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                    .await?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = sender.send_request(req).await?;
            let (parts, body) = resp.into_parts();
            let col = body.collect().await?;
            let trailers = col.trailers().cloned();
            let bytes = col.to_bytes();
            drop(sender);
            let _ = conn_task.await;
            srv_task.abort();
            Ok::<_, Box<dyn std::error::Error>>((parts, bytes, trailers))
        }
    };

    // 1. HTTP/1.1 gzip: Node A MISS -> Node B HIT-L2 -> Node B HIT
    let req_gz = || {
        Request::builder()
            .method(Method::GET)
            .uri("/api/catalog")
            .header(hyper::header::HOST, "gateway.example")
            .header(hyper::header::ACCEPT_LANGUAGE, "de")
            .header(hyper::header::ACCEPT_ENCODING, "gzip")
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    let (p1, b1) = send_h1(stack_a.clone(), req_gz()).await?;
    assert_eq!(p1.status, StatusCode::OK);
    assert_eq!(p1.headers.get("x-praeco-cache").unwrap(), "MISS");
    assert_eq!(p1.headers.get(hyper::header::CONTENT_ENCODING).unwrap(), "gzip");
    node_a.flush_writes().await;

    let (p2, b2) = send_h1(stack_b.clone(), req_gz()).await?;
    assert_eq!(p2.status, StatusCode::OK);
    assert_eq!(p2.headers.get("x-praeco-cache").unwrap(), "HIT-L2");
    assert_eq!(p2.headers.get(hyper::header::CONTENT_ENCODING).unwrap(), "gzip");
    assert!(
        p2.headers
            .get_all(hyper::header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.to_ascii_lowercase().contains("accept-encoding"))
    );
    let mut dec_gz = Vec::new();
    GzipDecoder::new(std::io::Cursor::new(&b2))
        .read_to_end(&mut dec_gz)
        .await?;
    assert_eq!(Bytes::from(dec_gz), expected_catalog_bytes);
    assert_eq!(b1, b2);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let (p3, _) = send_h1(stack_b.clone(), req_gz()).await?;
    assert_eq!(p3.headers.get("x-praeco-cache").unwrap(), "HIT");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 2. HTTP/2 brotli: Node A MISS -> Node B HIT-L2
    let req_br = || {
        Request::builder()
            .method(Method::GET)
            .uri("https://gateway.example/api/catalog")
            .header(hyper::header::ACCEPT_LANGUAGE, "en")
            .header(hyper::header::ACCEPT_ENCODING, "br")
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    let (h2_p1, _, _) = send_h2(stack_a.clone(), req_br()).await?;
    assert_eq!(h2_p1.status, StatusCode::OK);
    assert_eq!(h2_p1.headers.get("x-praeco-cache").unwrap(), "MISS");
    assert_eq!(h2_p1.headers.get(hyper::header::CONTENT_ENCODING).unwrap(), "br");
    node_a.flush_writes().await;

    let (h2_p2, h2_b2, _) = send_h2(stack_b.clone(), req_br()).await?;
    assert_eq!(h2_p2.status, StatusCode::OK);
    assert_eq!(h2_p2.headers.get("x-praeco-cache").unwrap(), "HIT-L2");
    assert_eq!(h2_p2.headers.get(hyper::header::CONTENT_ENCODING).unwrap(), "br");
    let mut dec_br = Vec::new();
    BrotliDecoder::new(std::io::Cursor::new(&h2_b2))
        .read_to_end(&mut dec_br)
        .await?;
    assert_eq!(Bytes::from(dec_br), expected_catalog_bytes);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // 3. HTTP/2 Unary gRPC: trailer replay + zero HTTP compression even with Accept-Encoding: gzip (G-02)
    let req_grpc = || {
        let mut frame = Vec::with_capacity(9);
        frame.push(0);
        frame.extend_from_slice(&4u32.to_be_bytes());
        frame.extend_from_slice(b"ping");
        Request::builder()
            .method(Method::POST)
            .uri("https://gateway.example/chat.ChatService/GetItems")
            .header(hyper::header::CONTENT_TYPE, "application/grpc")
            .header(hyper::header::ACCEPT_ENCODING, "gzip")
            .body(Full::new(Bytes::from(frame)))
            .unwrap()
    };
    let (g_p1, g_b1, g_t1) = send_h2(stack_a.clone(), req_grpc()).await?;
    assert_eq!(g_p1.status, StatusCode::OK);
    assert_eq!(g_p1.headers.get("x-praeco-cache").unwrap(), "MISS");
    assert!(g_p1.headers.get(hyper::header::CONTENT_ENCODING).is_none());
    assert_eq!(
        g_t1.as_ref().and_then(|t| t.get("grpc-status")).unwrap(),
        "0"
    );
    node_a.flush_writes().await;

    let (g_p2, g_b2, g_t2) = send_h2(stack_b.clone(), req_grpc()).await?;
    assert_eq!(g_p2.status, StatusCode::OK);
    assert_eq!(g_p2.headers.get("x-praeco-cache").unwrap(), "HIT-L2");
    assert!(g_p2.headers.get(hyper::header::CONTENT_ENCODING).is_none());
    assert_eq!(g_b1, g_b2);
    assert_eq!(
        g_t2.as_ref().and_then(|t| t.get("grpc-status")).unwrap(),
        "0"
    );
    assert_eq!(
        g_t2.as_ref().and_then(|t| t.get("x-grpc-tag")).unwrap(),
        "ok"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

    // 4. Binary grpc-web+proto over HTTP/1.1 L2
    let req_grpc_web = || {
        let mut frame = vec![0x00];
        frame.extend_from_slice(&4u32.to_be_bytes());
        frame.extend_from_slice(b"call");
        Request::builder()
            .method(Method::POST)
            .uri("/rpc/GrpcWebItems")
            .header(hyper::header::HOST, "gateway.example")
            .header(hyper::header::CONTENT_TYPE, "application/grpc-web+proto")
            .body(Full::new(Bytes::from(frame)))
            .unwrap()
    };
    let (w_p1, w_b1) = send_h1(stack_a, req_grpc_web()).await?;
    assert_eq!(w_p1.status, StatusCode::OK);
    assert_eq!(w_p1.headers.get("x-praeco-cache").unwrap(), "MISS");
    node_a.flush_writes().await;

    let (w_p2, w_b2) = send_h1(stack_b, req_grpc_web()).await?;
    assert_eq!(w_p2.status, StatusCode::OK);
    assert_eq!(w_p2.headers.get("x-praeco-cache").unwrap(), "HIT-L2");
    assert_eq!(w_b1, w_b2);
    assert!(w_b2.windows(b"grpc-status: 0\r\n".len()).any(|w| w == b"grpc-status: 0\r\n"));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 4);

    cancel.cancel();
    Ok(())
}

/// Verifies Step 3 (`ServiceType::Web` + `build_service_stack_with_registry`):
/// - `build_service_stack` (without registry) fails closed when `service = "Web"`.
/// - Inherited WAF (`AllowedPathes`) & `Rbac` rules derived from `WebRouter` protect
///   the handler without repeating them in `Config.toml`.
/// - Typed extractors (`Path<u64>`, `Query<T>`, `Json<T>`, `UserRoles`, `TraceId`) work
///   end-to-end inside `build_service_stack_with_registry`.
#[cfg(feature = "web")]
#[tokio::test]
async fn test_service_type_web_inherits_waf_and_rbac_and_extracts_typed_inputs()
-> Result<(), Box<dyn std::error::Error>> {
    use praeco_rs::configuration::{RoleVec, UserRole};
    use praeco_rs::web::{Json, Path, Query, TraceId, UserRoles, WebRouter};
    use praeco_rs::{ServiceRegistry, build_service_stack_with_registry};
    use serde::{Deserialize, Serialize};
    use tower::ServiceExt;

    #[derive(Deserialize)]
    struct CurrencyQuery {
        currency: String,
    }

    #[derive(Deserialize)]
    struct CreateOrderReq {
        item: String,
        qty: u32,
    }

    #[derive(Serialize)]
    struct OrderResp {
        id: u64,
        currency: String,
        viewer: bool,
        trace_id: Option<String>,
    }

    ensure_crypto_provider();

    let web_router = WebRouter::new()
        .get_with_waf_and_roles(
            "/orders/{id}",
            "/orders/*",
            r"^/orders/[0-9]+(?:\?currency=(?:EUR|USD))?$",
            &["Admin", "Viewer"],
            |Path(id): Path<u64>,
             Query(q): Query<CurrencyQuery>,
             roles: UserRoles,
             TraceId(trace_id): TraceId| async move {
                (
                    StatusCode::OK,
                    Json(OrderResp {
                        id,
                        currency: q.currency,
                        viewer: roles.has_role("Viewer"),
                        trace_id,
                    }),
                )
            },
        )?
        .post_with_roles(
            "/orders",
            &["Admin"],
            |TraceId(trace_id): TraceId, Json(payload): Json<CreateOrderReq>| async move {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "created": payload.item,
                        "qty": payload.qty,
                        "trace_id": trace_id,
                    })),
                )
            },
        )?;

    let mut registry = ServiceRegistry::new();
    registry.register_web("orders_web", web_router)?;

    let toml_cfg = r#"
        [[Server]]
        name = "web_orders_service"
        ip = "127.0.0.1"
        port = 18090
        protocol = "http"
        authentication = "None"
        service = "Web"
        web_handler = "orders_web"
        enabled = true

        [Server.Layers]
        enabled = ["TraceId", "PathSanitizer", "Inspection", "Rbac"]
    "#;

    let mut loaded: Config = toml::from_str(toml_cfg)?;
    for s in loaded.servers.iter_mut() {
        s.finalize_with_registry(Some(&registry))?;
    }
    let srv = Arc::new(
        loaded
            .servers
            .into_iter()
            .next()
            .expect("one [[Server]] expected"),
    );

    // Fail-closed: `build_service_stack` without registry must reject `service = "Web"`
    let missing_reg_err = build_service_stack(&srv)
        .err()
        .expect("build_service_stack without registry must reject service = \"Web\"");
    assert!(missing_reg_err.to_string().contains("ServiceRegistry"));

    let stack = build_service_stack_with_registry(&srv, &registry)?;

    // 1. Authorized Viewer GET with valid query hits handler and extracts all typed inputs
    let mut viewer_roles = RoleVec::<6>::new();
    viewer_roles.push(UserRole("Viewer".to_string()));
    let viewer_roles = Arc::new(viewer_roles);

    let mut req_ok = Request::builder()
        .method(Method::GET)
        .uri("/orders/42?currency=EUR")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    req_ok.extensions_mut().insert(Arc::clone(&viewer_roles));
    let resp_ok = stack.clone().oneshot(req_ok).await?;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let ok_json: serde_json::Value =
        serde_json::from_slice(&resp_ok.into_body().collect().await?.to_bytes())?;
    assert_eq!(ok_json["id"], 42);
    assert_eq!(ok_json["currency"], "EUR");
    assert_eq!(ok_json["viewer"], true);
    assert!(
        ok_json["trace_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("00-"))
    );

    // 2. Viewer POST /orders rejected 403 Forbidden by inherited Rbac rule (`Admin` required)
    let mut req_viewer_post = Request::builder()
        .method(Method::POST)
        .uri("/orders")
        .body(
            Full::new(Bytes::from_static(br#"{"item":"book","qty":2}"#))
                .map_err(SrvError::from)
                .boxed(),
        )?;
    req_viewer_post.extensions_mut().insert(viewer_roles);
    let resp_viewer_post = stack.clone().oneshot(req_viewer_post).await?;
    assert_eq!(resp_viewer_post.status(), StatusCode::FORBIDDEN);

    // 3. Admin POST /orders succeeds (201 Created)
    let mut admin_roles = RoleVec::<6>::new();
    admin_roles.push(UserRole("Admin".to_string()));
    let admin_roles = Arc::new(admin_roles);

    let mut req_admin_post = Request::builder()
        .method(Method::POST)
        .uri("/orders")
        .body(
            Full::new(Bytes::from_static(br#"{"item":"book","qty":2}"#))
                .map_err(SrvError::from)
                .boxed(),
        )?;
    req_admin_post
        .extensions_mut()
        .insert(Arc::clone(&admin_roles));
    let resp_admin_post = stack.clone().oneshot(req_admin_post).await?;
    assert_eq!(resp_admin_post.status(), StatusCode::CREATED);
    let post_json: serde_json::Value =
        serde_json::from_slice(&resp_admin_post.into_body().collect().await?.to_bytes())?;
    assert_eq!(post_json["created"], "book");
    assert_eq!(post_json["qty"], 2);

    // 4. Disallowed query param & unlisted path blocked 403 Forbidden by inherited Inspection WAF
    let mut req_bad_query = Request::builder()
        .method(Method::GET)
        .uri("/orders/42?currency=CHF")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    req_bad_query
        .extensions_mut()
        .insert(Arc::clone(&admin_roles));
    assert_eq!(
        stack.clone().oneshot(req_bad_query).await?.status(),
        StatusCode::FORBIDDEN
    );

    let mut req_unlisted = Request::builder()
        .method(Method::GET)
        .uri("/unlisted")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    req_unlisted.extensions_mut().insert(admin_roles);
    assert_eq!(
        stack.oneshot(req_unlisted).await?.status(),
        StatusCode::FORBIDDEN
    );

    Ok(())
}

/// Verifies Step 3 (`RouterService` + `backend_type = "web"` Strangler-Fig routing):
/// - Longest-prefix dispatch routes `/api/orders/*` and bare `/api/orders` to `"new_orders"`
///   in-process (0 upstream network hits) while `/api/*` falls through to legacy `rest` upstream.
/// - `strip_prefix = true` rewrites `/api/v2/catalog/sku-9?fmt=compact` -> `/sku-9?fmt=compact`
///   and bare `/api/v2/catalog` -> `/` before invoking the `WebRouter`.
/// - All Praeco `Extensions` (`Claims`, `SanCertExtension`, `UserRoles`, `TraceId`) and
///   original headers (`Authorization`) survive into the in-process handler.
#[cfg(feature = "web")]
#[tokio::test]
async fn test_router_strangler_fig_web_backend_longest_prefix_strip_prefix_and_extensions()
-> Result<(), Box<dyn std::error::Error>> {
    use praeco_rs::configuration::{RoleVec, UserRole};
    use praeco_rs::web::{
        ClientSan, FromRequestParts as _, Json, JwtClaims, Path, Query, TraceId, UserRoles,
        WebRouter,
    };
    use praeco_rs::{Claims, SanCertExtension, ServiceRegistry, build_service_stack_with_registry};
    use serde::Deserialize;
    use tower::ServiceExt;

    #[derive(Deserialize)]
    struct FmtQuery {
        fmt: Option<String>,
    }

    ensure_crypto_provider();

    let upstream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream_hits_ref = Arc::clone(&upstream_hits);
    let (legacy_addr, cancel_legacy) = spawn_mock_http_backend(move |_n, path| {
        let hit = upstream_hits_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        (
            StatusCode::OK,
            format!(r#"{{"source":"legacy","path":"{path}","hits":{hit}}}"#),
        )
    })
    .await?;

    let new_orders = WebRouter::new()
        .get("/api/orders", |TraceId(tid): TraceId| async move {
            (
                StatusCode::OK,
                Json(serde_json::json!({"handler": "new_orders_root", "trace_id": tid})),
            )
        })?
        .get("/api/orders/{id}", |Path(id): Path<u64>| async move {
            (
                StatusCode::OK,
                Json(serde_json::json!({"handler": "new_orders", "id": id})),
            )
        })?;

    let catalog_v2 = WebRouter::new()
        .get("/", || async {
            (
                StatusCode::OK,
                Json(serde_json::json!({"handler": "catalog_root"})),
            )
        })?
        .get(
            "/{sku}",
            |req: Request<praeco_rs::web::WebBody>| async move {
                // Verify original headers and Praeco Extensions were NOT stripped by proxy header sanitization
                let auth = req
                    .headers()
                    .get(hyper::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let Path(sku) = Path::<String>::from_request_parts(&req, &())
                    .unwrap_or(Path(String::new()));
                let Query(q) = Query::<FmtQuery>::from_request_parts(&req, &())
                    .unwrap_or(Query(FmtQuery { fmt: None }));
                let JwtClaims(claims) = JwtClaims::from_request_parts(&req, &())
                    .unwrap_or_default();
                let ClientSan(san) = ClientSan::from_request_parts(&req, &())
                    .unwrap_or_default();
                let roles = UserRoles::from_request_parts(&req, &())
                    .unwrap_or_default();
                let TraceId(trace_id) = TraceId::from_request_parts(&req, &())
                    .unwrap_or(TraceId(None));

                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "handler": "catalog_sku",
                        "sku": sku,
                        "fmt": q.fmt,
                        "auth": auth,
                        "sub": claims.map(|c| c.sub),
                        "san": san,
                        "is_admin": roles.has_role("Admin"),
                        "trace_id": trace_id,
                    })),
                )
            },
        )?;

    let mut registry = ServiceRegistry::new();
    registry.register_web("new_orders", new_orders)?;
    registry.register_web("catalog_v2", catalog_v2)?;

    let toml_cfg = format!(
        r#"
        [[Server]]
        name = "strangler_portal"
        ip = "127.0.0.1"
        port = 18091
        protocol = "http"
        authentication = "None"
        service = "Router"
        enabled = true

        [Server.Layers]
        enabled = ["TraceId", "PathSanitizer", "Rbac"]

        [Server.rbac]
        "GET /api/*" = ["Admin", "Viewer"]

        [Server.ReverseRoutes."/api/orders/"]
        backend_type = "web"
        handler = "new_orders"
        strip_prefix = false

        [Server.ReverseRoutes."/api/v2/catalog/"]
        backend_type = "web"
        handler = "catalog_v2"
        strip_prefix = true

        [Server.ReverseRoutes."/api/"]
        backend_type = "rest"
        upstreams = ["http://{legacy_addr}"]

        [Server.RouterParams]
        protocol = "http"
        authentication = "None"
        "#
    );

    let mut loaded: Config = toml::from_str(&toml_cfg)?;
    for s in loaded.servers.iter_mut() {
        s.finalize_with_registry(Some(&registry))?;
    }
    let srv = Arc::new(
        loaded
            .servers
            .into_iter()
            .next()
            .expect("one [[Server]] expected"),
    );

    let stack = build_service_stack_with_registry(&srv, &registry)?;

    let mut roles = RoleVec::<6>::new();
    roles.push(UserRole("Admin".to_string()));
    let roles = Arc::new(roles);

    let attach_ctx = |req: &mut Request<SrvBody>| {
        req.extensions_mut().insert(Arc::clone(&roles));
        req.extensions_mut()
            .insert(SanCertExtension::from("svc-client.example"));
        req.extensions_mut().insert(
            Claims::new("user-42", "praeco-idp", u64::MAX)
                .with_audience("portal")
                .with_oids(["1"]),
        );
    };

    // 1a. `/api/orders/77` -> "new_orders" (0 legacy hits)
    let mut r_order = Request::builder()
        .method(Method::GET)
        .uri("/api/orders/77")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    attach_ctx(&mut r_order);
    let resp_order = stack.clone().oneshot(r_order).await?;
    assert_eq!(resp_order.status(), StatusCode::OK);
    let json_order: serde_json::Value =
        serde_json::from_slice(&resp_order.into_body().collect().await?.to_bytes())?;
    assert_eq!(json_order["handler"], "new_orders");
    assert_eq!(json_order["id"], 77);
    assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 1b. Bare `/api/orders` (without trailing slash) also hits "new_orders", NOT `/api/`
    let mut r_orders_root = Request::builder()
        .method(Method::GET)
        .uri("/api/orders")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    attach_ctx(&mut r_orders_root);
    let resp_orders_root = stack.clone().oneshot(r_orders_root).await?;
    assert_eq!(resp_orders_root.status(), StatusCode::OK);
    let json_orders_root: serde_json::Value =
        serde_json::from_slice(&resp_orders_root.into_body().collect().await?.to_bytes())?;
    assert_eq!(json_orders_root["handler"], "new_orders_root");
    assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 2a. `/api/v2/catalog/sku-9?fmt=compact` (strip_prefix=true) -> `/sku-9?fmt=compact` + preserves Auth + Extensions
    let mut r_cat_sku = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog/sku-9?fmt=compact")
        .header(hyper::header::AUTHORIZATION, "Bearer secret-jwt")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    attach_ctx(&mut r_cat_sku);
    let resp_cat_sku = stack.clone().oneshot(r_cat_sku).await?;
    assert_eq!(resp_cat_sku.status(), StatusCode::OK);
    let json_sku: serde_json::Value =
        serde_json::from_slice(&resp_cat_sku.into_body().collect().await?.to_bytes())?;
    assert_eq!(json_sku["handler"], "catalog_sku");
    assert_eq!(json_sku["sku"], "sku-9");
    assert_eq!(json_sku["fmt"], "compact");
    assert_eq!(json_sku["auth"], "Bearer secret-jwt");
    assert_eq!(json_sku["sub"], "user-42");
    assert_eq!(json_sku["san"], "svc-client.example");
    assert_eq!(json_sku["is_admin"], true);
    assert!(
        json_sku["trace_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("00-"))
    );
    assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 2b. Bare `/api/v2/catalog` (strip_prefix=true) -> `/`
    let mut r_cat_root = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    attach_ctx(&mut r_cat_root);
    let resp_cat_root = stack.clone().oneshot(r_cat_root).await?;
    assert_eq!(resp_cat_root.status(), StatusCode::OK);
    let json_cat_root: serde_json::Value =
        serde_json::from_slice(&resp_cat_root.into_body().collect().await?.to_bytes())?;
    assert_eq!(json_cat_root["handler"], "catalog_root");
    assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 3. `/api/users/5` falls through to legacy `rest` upstream (1 hit)
    let mut r_legacy = Request::builder()
        .method(Method::GET)
        .uri("/api/users/5")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    attach_ctx(&mut r_legacy);
    let resp_legacy = stack.oneshot(r_legacy).await?;
    assert_eq!(resp_legacy.status(), StatusCode::OK);
    let json_legacy: serde_json::Value =
        serde_json::from_slice(&resp_legacy.into_body().collect().await?.to_bytes())?;
    assert_eq!(json_legacy["source"], "legacy");
    assert_eq!(json_legacy["path"], "/users/5");
    assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    cancel_legacy.cancel();
    Ok(())
}

#[cfg(feature = "web")]
struct Step4ScopedTempDir(std::path::PathBuf);

#[cfg(feature = "web")]
impl Step4ScopedTempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp test directory");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }

    fn toml_path(&self, rel: &str) -> String {
        self.0.join(rel).to_string_lossy().replace('\\', "\\\\")
    }
}

#[cfg(feature = "web")]
impl Drop for Step4ScopedTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Verifies Step 4 / T-04: A single `Router` stack combines all 6 backend types on one server:
/// `/` (`static_files` + `spa_fallback`), `/old-orders` (`redirect`), `/stub/version` (`mock`),
/// `/api/orders/` (`web`), `/api/` (`rest` mock upstream), and `/_admin` (`admin` protected by RBAC).
#[cfg(feature = "web")]
#[tokio::test]
async fn test_unified_hybrid_router_combines_all_six_backend_types()
-> Result<(), Box<dyn std::error::Error>> {
    use praeco_rs::configuration::{RoleVec, UserRole};
    use praeco_rs::web::{Json, Path, TraceId, WebRouter};
    use praeco_rs::{ServiceRegistry, build_service_stack_with_registry};
    use tower::ServiceExt;

    ensure_crypto_provider();

    let tmp = Step4ScopedTempDir::new("praeco_it_t04");
    let dist_dir = tmp.path().join("dist");
    std::fs::create_dir_all(&dist_dir)?;
    std::fs::write(dist_dir.join("index.html"), b"<html><body>Hybrid Portal</body></html>")?;
    let dist_str = tmp.toml_path("dist");

    let upstream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream_hits_ref = Arc::clone(&upstream_hits);
    let (legacy_addr, cancel_legacy) = spawn_mock_http_backend(move |_n, path| {
        let hit = upstream_hits_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        (
            StatusCode::OK,
            format!(r#"{{"source":"legacy","path":"{path}","hits":{hit}}}"#),
        )
    })
    .await?;

    let new_orders = WebRouter::new().get(
        "/api/orders/{id}",
        |Path(id): Path<u64>, TraceId(trace_id): TraceId| async move {
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "source": "rust_web",
                    "order_id": id,
                    "trace_id": trace_id,
                })),
            )
        },
    )?;

    let mut registry = ServiceRegistry::new();
    registry.register_web("new_orders", new_orders)?;

    let toml_cfg = format!(
        r#"
        [[Server]]
        name = "unified_hybrid_portal"
        ip = "127.0.0.1"
        port = 18092
        protocol = "http"
        authentication = "None"
        service = "Router"
        enabled = true

        [Server.Layers]
        enabled = ["TraceId", "PathSanitizer", "Rbac", "Compression"]

        [Server.rbac]
        "GET /*" = ["*"]
        "GET /_admin/*" = ["Admin"]

        [Server.ReverseRoutes."/"]
        backend_type = "static_files"
        root_dir = "{dist_str}"
        spa_fallback = true

        [Server.ReverseRoutes."/old-orders"]
        backend_type = "redirect"
        redirect_target = "/orders"
        redirect_status = 301

        [Server.ReverseRoutes."/stub/version"]
        backend_type = "mock"
        mock_status = 200
        mock_content_type = "application/json"
        mock_body = '{{"version":"2.0"}}'

        [Server.ReverseRoutes."/api/orders/"]
        backend_type = "web"
        handler = "new_orders"
        strip_prefix = false

        [Server.ReverseRoutes."/api/"]
        backend_type = "rest"
        upstreams = ["http://{legacy_addr}"]

        [Server.ReverseRoutes."/_admin"]
        backend_type = "admin"

        [Server.RouterParams]
        protocol = "http"
        authentication = "None"
        "#
    );

    let mut loaded: Config = toml::from_str(&toml_cfg)?;
    for srv in loaded.servers.iter_mut() {
        srv.finalize_with_registry(Some(&registry))?;
    }
    let srv_cfg = Arc::new(
        loaded
            .servers
            .into_iter()
            .next()
            .expect("one [[Server]] expected"),
    );

    let stack = build_service_stack_with_registry(&srv_cfg, &registry)?;

    // 1. SPA root and unknown client-side route (/orders) served from static_files
    for path in ["/", "/orders"] {
        let resp = stack
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::OK, "GET {path}");
        let body = resp.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"<html><body>Hybrid Portal</body></html>");
    }

    // 2. Edge redirect 301 /old-orders -> /orders
    let r_redir = stack
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/old-orders")
                .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?,
        )
        .await?;
    assert_eq!(r_redir.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        r_redir
            .headers()
            .get(hyper::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/orders")
    );

    // 3. Static mock JSON response
    let r_mock = stack
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/stub/version")
                .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?,
        )
        .await?;
    assert_eq!(r_mock.status(), StatusCode::OK);
    assert_eq!(
        &r_mock.into_body().collect().await?.to_bytes()[..],
        br#"{"version":"2.0"}"#
    );

    // 4. Strangler-Fig WebRouter (/api/orders/42) -> 0 upstream hits
    let r_web = stack
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/orders/42")
                .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?,
        )
        .await?;
    assert_eq!(r_web.status(), StatusCode::OK);
    let json_web: serde_json::Value =
        serde_json::from_slice(&r_web.into_body().collect().await?.to_bytes())?;
    assert_eq!(json_web["source"], "rust_web");
    assert_eq!(json_web["order_id"], 42);
    assert!(
        json_web["trace_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("00-"))
    );
    assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 5. Legacy REST upstream (/api/users/7) -> 1 upstream hit
    let r_rest = stack
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/users/7")
                .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?,
        )
        .await?;
    assert_eq!(r_rest.status(), StatusCode::OK);
    let json_rest: serde_json::Value =
        serde_json::from_slice(&r_rest.into_body().collect().await?.to_bytes())?;
    assert_eq!(json_rest["source"], "legacy");
    assert_eq!(json_rest["path"], "/users/7");
    assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 6. Admin /_admin/status protected fail-closed by RBAC (403 anonymous, 200 for Admin)
    let r_admin_denied = stack
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/_admin/status")
                .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?,
        )
        .await?;
    assert_eq!(r_admin_denied.status(), StatusCode::FORBIDDEN);

    let mut admin_roles = RoleVec::<6>::new();
    admin_roles.push(UserRole("Admin".to_string()));
    let mut req_admin = Request::builder()
        .method(Method::GET)
        .uri("/_admin/status")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    req_admin.extensions_mut().insert(Arc::new(admin_roles));
    let r_admin_ok = stack.oneshot(req_admin).await?;
    assert_eq!(r_admin_ok.status(), StatusCode::OK);
    let status_json: serde_json::Value =
        serde_json::from_slice(&r_admin_ok.into_body().collect().await?.to_bytes())?;
    assert!(status_json["servers"].is_array());

    cancel_legacy.cancel();
    Ok(())
}

/// Verifies Step 4 / T-05 (L1 + L2 Cache & Compression in front of `backend_type = "web"` and
/// `backend_type = "static_files"` over real HTTP/1.1 + HTTP/2 `tokio::io::duplex` streams):
/// - `GET /api/orders/42` on Node A (`gzip`) caches (`MISS` -> L2 precompressed), then Node B (`br`)
///   answers `HIT-L2` without calling the Rust `WebRouter` handler.
/// - `POST /api/orders/create` triggers declarative `[Server.Layers.Cache.invalidations]` across L1+L2,
///   so subsequent `GET /api/orders/42` hits the Rust handler again (`MISS`).
/// - `GET /assets/bundle.js` (`static_files`) is served via `Compression` + L1/L2 (`MISS` on Node A
///   `gzip` -> `HIT-L2` on Node B `br`) with identical decompressed asset bytes.
#[cfg(all(feature = "web", feature = "cache-l2-dragonfly"))]
#[tokio::test]
async fn test_l1_l2_cache_and_compression_in_front_of_web_and_static_files_over_duplex()
-> Result<(), Box<dyn std::error::Error>> {
    use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder};
    use praeco_rs::web::{Json, Path, WebRouter};
    use praeco_rs::{
        BoxedCloneService, ServiceRegistry, SharedResponseCache,
        build_service_stack_with_registry_and_cache,
        configuration::GlobalCacheConfig,
        middleware::{InMemoryL2Cluster, L2CacheBackend},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;

    ensure_crypto_provider();

    let tmp = Step4ScopedTempDir::new("praeco_it_t05");
    let assets_dir = tmp.path().join("assets");
    std::fs::create_dir_all(&assets_dir)?;
    let bundle_text = format!(
        "export const PRAECO_PORTAL_BUNDLE = {};\n",
        serde_json::to_string(&vec!["asset-chunk-payload"; 48])?
    );
    let expected_bundle_bytes = Bytes::from(bundle_text.into_bytes());
    std::fs::write(assets_dir.join("bundle.js"), &expected_bundle_bytes)?;
    let assets_str = tmp.toml_path("assets");

    let cluster = InMemoryL2Cluster::new();
    let mut global_cfg = GlobalCacheConfig::default();
    global_cfg.enabled = true;
    global_cfg.max_bytes = 4 * 1024 * 1024;
    global_cfg.default_ttl_seconds = 60;
    global_cfg.max_entry_bytes = 1024 * 1024;
    global_cfg.max_request_body_bytes = 64 * 1024;
    global_cfg.respect_cache_control = true;
    global_cfg.expose_cache_header = true;

    let node_a_handle = Arc::new(std::sync::OnceLock::new());
    let cluster_a = Arc::clone(&cluster);
    let handle_a_ref = Arc::clone(&node_a_handle);
    let cache_a = SharedResponseCache::new_with_l2_factory(global_cfg.clone(), move |on_inv| {
        let backend = cluster_a.connect_node(
            "hybrid_l2",
            std::time::Duration::from_secs(30),
            std::time::Duration::from_millis(200),
            64,
            4 * 1024 * 1024,
            on_inv,
        );
        let _ = handle_a_ref.set(Arc::clone(&backend));
        backend as Arc<dyn L2CacheBackend>
    });

    let cache_b = SharedResponseCache::new_with_l2_factory(global_cfg, move |on_inv| {
        cluster.connect_node(
            "hybrid_l2",
            std::time::Duration::from_secs(30),
            std::time::Duration::from_millis(200),
            64,
            4 * 1024 * 1024,
            on_inv,
        ) as Arc<dyn L2CacheBackend>
    });
    let node_a = node_a_handle.get().expect("node A handle captured");

    let web_hits = Arc::new(AtomicUsize::new(0));
    let expected_order_items = vec!["hybrid-cached-order-line"; 48];
    let make_registry = |hits: Arc<AtomicUsize>, items: Vec<&'static str>| -> anyhow::Result<ServiceRegistry> {
        let hits_get = Arc::clone(&hits);
        let items_get = items;
        let web_router = WebRouter::new()
            .get("/api/orders/{id}", move |Path(id): Path<u64>| {
                let hit = hits_get.fetch_add(1, Ordering::SeqCst) + 1;
                let items_val = items_get.clone();
                async move {
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "order_id": id,
                            "handler_hit": hit,
                            "lines": items_val,
                        })),
                    )
                }
            })?
            .post("/api/orders/create", || async {
                (StatusCode::CREATED, Json(serde_json::json!({"created": true})))
            })?;
        let mut reg = ServiceRegistry::new();
        reg.register_web("orders_api", web_router)?;
        Ok(reg)
    };

    let reg_a = make_registry(Arc::clone(&web_hits), expected_order_items.clone())?;
    let reg_b = make_registry(Arc::clone(&web_hits), expected_order_items)?;

    let make_cfg = |name: &str, reg: &ServiceRegistry| -> Result<Arc<ServerConfig>, Box<dyn std::error::Error>> {
        let toml_cfg = format!(
            r#"
            [[Server]]
            name = "{name}"
            ip = "127.0.0.1"
            port = 18093
            protocol = "http"
            service = "Router"
            authentication = "None"

            [Server.Layers]
            enabled = ["TraceId", "PathSanitizer", "Compression", "Cache"]

            [Server.Layers.Cache]
            namespace = "hybrid_l2_ns"

            [Server.Layers.Cache.rules."GET /api/orders/*"]
            ttl_seconds = 60
            scope = "public"
            expose_cache_header = true

            [Server.Layers.Cache.rules."GET /assets/*"]
            ttl_seconds = 60
            scope = "public"
            expose_cache_header = true

            [Server.Layers.Cache.invalidations]
            "POST /api/orders/*" = ["hybrid_l2_ns"]

            [Server.ReverseRoutes."/api/orders/"]
            backend_type = "web"
            handler = "orders_api"
            strip_prefix = false

            [Server.ReverseRoutes."/assets/"]
            backend_type = "static_files"
            root_dir = "{assets_str}"
            strip_prefix = true
            "#
        );
        let mut loaded: Config = toml::from_str(&toml_cfg)?;
        for s in loaded.servers.iter_mut() {
            s.finalize_with_registry(Some(reg))?;
        }
        Ok(Arc::new(loaded.servers.into_iter().next().expect("server")))
    };

    let cfg_a = make_cfg("hybrid_l2_node_a", &reg_a)?;
    let cfg_b = make_cfg("hybrid_l2_node_b", &reg_b)?;
    let stack_a = build_service_stack_with_registry_and_cache(&cfg_a, &reg_a, cache_a)?;
    let stack_b = build_service_stack_with_registry_and_cache(&cfg_b, &reg_b, cache_b)?;

    let oids = Arc::new(cfg_a.oid_mapping.clone());
    let peer: SocketAddr = "127.0.0.1:41010".parse()?;
    let cancel = CancellationToken::new();

    let send_h1 = |stack: BoxedCloneService, req: Request<Full<Bytes>>| {
        let oids = Arc::clone(&oids);
        let tok = cancel.clone();
        async move {
            let (client_io, server_io) = tokio::io::duplex(128 * 1024);
            let h = ConnectionHandler::new(stack, peer, vec![], None, None, oids);
            let srv_task = tokio::spawn(serve_http_connection(server_io, h, tok));
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(client_io)).await?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = sender.send_request(req).await?;
            let (parts, body) = resp.into_parts();
            let bytes = body.collect().await?.to_bytes();
            drop(sender);
            let _ = conn_task.await;
            srv_task.abort();
            Ok::<_, Box<dyn std::error::Error>>((parts, bytes))
        }
    };

    let send_h2 = |stack: BoxedCloneService, req: Request<Full<Bytes>>| {
        let oids = Arc::clone(&oids);
        let tok = cancel.clone();
        async move {
            let (client_io, server_io) = tokio::io::duplex(128 * 1024);
            let h = ConnectionHandler::new(stack, peer, vec![], None, None, oids);
            let srv_task = tokio::spawn(serve_http_connection(server_io, h, tok));
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                    .await?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = sender.send_request(req).await?;
            let (parts, body) = resp.into_parts();
            let bytes = body.collect().await?.to_bytes();
            drop(sender);
            let _ = conn_task.await;
            srv_task.abort();
            Ok::<_, Box<dyn std::error::Error>>((parts, bytes))
        }
    };

    let gunzip = |compressed: Bytes| async move {
        let mut dec = GzipDecoder::new(std::io::Cursor::new(compressed));
        let mut out = Vec::new();
        dec.read_to_end(&mut out).await?;
        Ok::<_, std::io::Error>(out)
    };
    let unbrotli = |compressed: Bytes| async move {
        let mut dec = BrotliDecoder::new(std::io::Cursor::new(compressed));
        let mut out = Vec::new();
        dec.read_to_end(&mut out).await?;
        Ok::<_, std::io::Error>(out)
    };

    // 1. WebRouter GET /api/orders/42: Node A (H1 gzip) MISS -> Node B (H2 br) HIT-L2
    let req_order_gz = || {
        Request::builder()
            .method(Method::GET)
            .uri("/api/orders/42")
            .header(hyper::header::HOST, "portal.example")
            .header(hyper::header::ACCEPT_ENCODING, "gzip")
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    let req_order_br = || {
        Request::builder()
            .method(Method::GET)
            .uri("/api/orders/42")
            .header(hyper::header::HOST, "portal.example")
            .header(hyper::header::ACCEPT_ENCODING, "br")
            .body(Full::new(Bytes::new()))
            .unwrap()
    };

    let (p1, b1) = send_h1(stack_a.clone(), req_order_gz()).await?;
    assert_eq!(p1.status, StatusCode::OK);
    assert_eq!(p1.headers.get("x-praeco-cache").unwrap(), "MISS");
    assert_eq!(p1.headers.get(hyper::header::CONTENT_ENCODING).unwrap(), "gzip");
    let dec1: serde_json::Value = serde_json::from_slice(&gunzip(b1).await?)?;
    assert_eq!(dec1["order_id"], 42);
    assert_eq!(dec1["handler_hit"], 1);
    assert_eq!(web_hits.load(Ordering::SeqCst), 1);
    node_a.flush_writes().await;

    let (p2, b2) = send_h2(stack_b.clone(), req_order_br()).await?;
    assert_eq!(p2.status, StatusCode::OK);
    assert_eq!(p2.headers.get("x-praeco-cache").unwrap(), "HIT-L2");
    assert_eq!(p2.headers.get(hyper::header::CONTENT_ENCODING).unwrap(), "br");
    let dec2: serde_json::Value = serde_json::from_slice(&unbrotli(b2).await?)?;
    assert_eq!(dec2, dec1);
    assert_eq!(web_hits.load(Ordering::SeqCst), 1);

    // 2. Declarative mutation invalidation on POST /api/orders/create invalidates Node A & B
    let req_post = Request::builder()
        .method(Method::POST)
        .uri("/api/orders/create")
        .header(hyper::header::HOST, "portal.example")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (p_post, _) = send_h1(stack_a.clone(), req_post).await?;
    assert_eq!(p_post.status, StatusCode::CREATED);
    node_a.flush_writes().await;

    let (p3, b3) = send_h2(stack_b.clone(), req_order_br()).await?;
    assert_eq!(p3.status, StatusCode::OK);
    assert_eq!(p3.headers.get("x-praeco-cache").unwrap(), "MISS");
    let dec3: serde_json::Value = serde_json::from_slice(&unbrotli(b3).await?)?;
    assert_eq!(dec3["handler_hit"], 2);
    assert_eq!(web_hits.load(Ordering::SeqCst), 2);

    // 3. StaticFiles GET /assets/bundle.js: Node A (H1 gzip) MISS -> Node B (H2 br) HIT-L2
    let req_asset_gz = Request::builder()
        .method(Method::GET)
        .uri("/assets/bundle.js")
        .header(hyper::header::HOST, "portal.example")
        .header(hyper::header::ACCEPT_ENCODING, "gzip")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let req_asset_br = Request::builder()
        .method(Method::GET)
        .uri("/assets/bundle.js")
        .header(hyper::header::HOST, "portal.example")
        .header(hyper::header::ACCEPT_ENCODING, "br")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let (a_p1, a_b1) = send_h1(stack_a, req_asset_gz).await?;
    assert_eq!(a_p1.status, StatusCode::OK);
    assert_eq!(a_p1.headers.get("x-praeco-cache").unwrap(), "MISS");
    assert_eq!(
        a_p1.headers.get(hyper::header::CONTENT_ENCODING).unwrap(),
        "gzip"
    );
    assert_eq!(Bytes::from(gunzip(a_b1).await?), expected_bundle_bytes);
    node_a.flush_writes().await;

    let (a_p2, a_b2) = send_h2(stack_b, req_asset_br).await?;
    assert_eq!(a_p2.status, StatusCode::OK);
    assert_eq!(a_p2.headers.get("x-praeco-cache").unwrap(), "HIT-L2");
    assert_eq!(
        a_p2.headers.get(hyper::header::CONTENT_ENCODING).unwrap(),
        "br"
    );
    assert_eq!(Bytes::from(unbrotli(a_b2).await?), expected_bundle_bytes);

    cancel.cancel();
    Ok(())
}

/// Verifies Step 5 / T-06 (`run_with_config_registry_and_signals`, Strangler-Fig live reload,
/// fail-closed `SIGHUP` dry-run against `ServiceRegistry`, rollback, and `/_admin/status`):
/// 1. Initial `Config.toml` routes `/api/orders/` to `backend_type = "rest"` (legacy upstream).
/// 2. Live reload (`Notify` / `SIGHUP` path) switches `/api/orders/` -> `backend_type = "web"`
///    (`"new_orders"`) via `ArcSwap` with zero listener restart; `/_admin/status` reflects it.
/// 3. Broken `Config.toml` (`handler = "missing_handler"`) fails dry-run fail-closed (`S-02`);
///    existing `"new_orders"` stack continues serving uninterrupted.
/// 4. Rollback `Config.toml` switches `/api/orders/` back to `rest` live.
#[cfg(feature = "web")]
#[tokio::test]
async fn test_live_reload_strangler_fig_switch_fail_closed_dry_run_and_rollback()
-> Result<(), Box<dyn std::error::Error>> {
    use praeco_rs::web::{Json, Path, WebRouter};
    use praeco_rs::{ServiceRegistry, run_with_config_registry_and_signals};
    use std::sync::atomic::{AtomicUsize, Ordering};

    ensure_crypto_provider();

    let tmp = Step4ScopedTempDir::new("praeco_it_t06_reload");
    let cfg_path = tmp.path().join("Config.toml");
    let cfg_path_str = cfg_path.to_string_lossy().to_string();

    let legacy_hits = Arc::new(AtomicUsize::new(0));
    let legacy_hits_ref = Arc::clone(&legacy_hits);
    let (legacy_addr, cancel_legacy) = spawn_mock_http_backend(move |_n, path| {
        let hit = legacy_hits_ref.fetch_add(1, Ordering::SeqCst) + 1;
        (
            StatusCode::OK,
            format!(r#"{{"source":"legacy","path":"{path}","hits":{hit}}}"#),
        )
    })
    .await?;

    // Reserve an ephemeral free TCP port on 127.0.0.1 for the reloadable server listener
    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let listen_addr = probe.local_addr()?;
    drop(probe);

    let new_orders = WebRouter::new().get("/api/orders/{id}", |Path(id): Path<u64>| async move {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "source": "rust_web",
                "order_id": id,
            })),
        )
    })?;

    let mut registry = ServiceRegistry::new();
    registry.register_web("new_orders", new_orders)?;

    let toml_rest_v1 = format!(
        r#"
        [[Server]]
        name = "live_reload_portal"
        ip = "127.0.0.1"
        port = {port}
        protocol = "http"
        authentication = "None"
        service = "Router"
        enabled = true

        [Server.Layers]
        enabled = ["TraceId", "Rbac"]

        [Server.rbac]
        "/*" = ["*"]

        [Server.ReverseRoutes."/api/orders/"]
        backend_type = "rest"
        upstreams = ["http://{legacy_addr}"]

        [Server.ReverseRoutes."/_admin"]
        backend_type = "admin"

        [Server.RouterParams]
        protocol = "http"
        authentication = "None"
        "#,
        port = listen_addr.port(),
    );

    let toml_web_v2 = format!(
        r#"
        [[Server]]
        name = "live_reload_portal"
        ip = "127.0.0.1"
        port = {port}
        protocol = "http"
        authentication = "None"
        service = "Router"
        enabled = true

        [Server.Layers]
        enabled = ["TraceId", "Rbac"]

        [Server.rbac]
        "/*" = ["*"]

        [Server.ReverseRoutes."/api/orders/"]
        backend_type = "web"
        handler = "new_orders"
        strip_prefix = false

        [Server.ReverseRoutes."/_admin"]
        backend_type = "admin"
        "#,
        port = listen_addr.port(),
    );

    let toml_broken_v3 = format!(
        r#"
        [[Server]]
        name = "live_reload_portal"
        ip = "127.0.0.1"
        port = {port}
        protocol = "http"
        authentication = "None"
        service = "Router"
        enabled = true

        [Server.Layers]
        enabled = ["TraceId", "Rbac"]

        [Server.rbac]
        "/*" = ["*"]

        [Server.ReverseRoutes."/api/orders/"]
        backend_type = "web"
        handler = "missing_handler"
        "#,
        port = listen_addr.port(),
    );

    std::fs::write(&cfg_path, &toml_rest_v1)?;
    let initial_cfg = Config::load_with_registry(&cfg_path_str, Some(&registry))?;

    let shutdown_token = CancellationToken::new();
    let reload_notify = Arc::new(tokio::sync::Notify::new());
    let runner_handle = tokio::spawn(run_with_config_registry_and_signals(
        initial_cfg,
        cfg_path_str.clone(),
        registry,
        shutdown_token.clone(),
        Some(Arc::clone(&reload_notify)),
    ));

    let http_get_json = |path: String| async move {
        let mut attempts = 0u32;
        let stream = loop {
            match tokio::net::TcpStream::connect(listen_addr).await {
                Ok(s) => break s,
                Err(_) if attempts < 60 => {
                    attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                Err(e) => return Err::<serde_json::Value, Box<dyn std::error::Error>>(e.into()),
            }
        };
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(hyper::header::HOST, listen_addr.to_string())
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await?.to_bytes();
        drop(sender);
        let _ = conn_task.await;
        Ok(serde_json::from_slice(&bytes)?)
    };

    // 1. Initial REST routing (1 legacy upstream hit)
    let j1 = http_get_json("/api/orders/42".to_string()).await?;
    assert_eq!(j1["source"], "legacy");
    assert_eq!(j1["path"], "/42");
    assert_eq!(legacy_hits.load(Ordering::SeqCst), 1);

    // 2. Live Strangler-Fig switch REST -> Web (`"new_orders"`)
    std::fs::write(&cfg_path, &toml_web_v2)?;
    reload_notify.notify_one();

    let mut switched = None;
    for _ in 0..80 {
        let j = http_get_json("/api/orders/42".to_string()).await?;
        if j["source"] == "rust_web" {
            switched = Some(j);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let j2 = switched.expect("live reload must switch /api/orders/ from rest to web");
    assert_eq!(j2["order_id"], 42);
    let hits_after_switch = legacy_hits.load(Ordering::SeqCst);

    // Verify Admin `/_admin/status` shows backend_type = "web" and handler = "new_orders"
    let status_json = http_get_json("/_admin/status".to_string()).await?;
    let portal_srv = status_json["servers"]
        .as_array()
        .and_then(|arr| arr.iter().find(|s| s["name"] == "live_reload_portal"))
        .expect("live_reload_portal server must appear in /_admin/status");
    let orders_route = portal_srv["routes"]
        .as_array()
        .and_then(|arr| arr.iter().find(|r| r["prefix"] == "/api/orders/"))
        .expect("/api/orders/ route must appear in /_admin/status");
    assert_eq!(orders_route["backend_type"], "web");
    assert_eq!(orders_route["handler"], "new_orders");
    assert_eq!(orders_route["strategy"], "Local");

    // 3. Broken Config.toml fails dry-run fail-closed; `"new_orders"` stays uninterrupted
    std::fs::write(&cfg_path, &toml_broken_v3)?;
    reload_notify.notify_one();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let j3 = http_get_json("/api/orders/42".to_string()).await?;
    assert_eq!(j3["source"], "rust_web");
    assert_eq!(j3["order_id"], 42);
    assert_eq!(legacy_hits.load(Ordering::SeqCst), hits_after_switch);

    // 4. Rollback Config.toml back to REST (`rest`)
    std::fs::write(&cfg_path, &toml_rest_v1)?;
    reload_notify.notify_one();

    let mut rolled_back = None;
    for _ in 0..80 {
        let j = http_get_json("/api/orders/42".to_string()).await?;
        if j["source"] == "legacy" {
            rolled_back = Some(j);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let j4 = rolled_back.expect("live rollback must switch /api/orders/ back to rest");
    assert_eq!(j4["source"], "legacy");
    assert!(legacy_hits.load(Ordering::SeqCst) > hits_after_switch);

    // 5. Graceful shutdown
    shutdown_token.cancel();
    let runner_res = runner_handle.await?;
    assert!(runner_res.is_ok());
    cancel_legacy.cancel();
    Ok(())
}

/// Verifies `WebRouter::with_state`, `State<S>`, and `FromRef<T>` end-to-end inside
/// `ServiceRegistry` for both `service = "Web"` (with inherited WAF & RBAC rules) and
/// `backend_type = "web"` inside `service = "Router"`.
#[cfg(feature = "web")]
#[tokio::test]
async fn test_service_registry_stateful_web_router_with_from_ref()
-> Result<(), Box<dyn std::error::Error>> {
    use praeco_rs::configuration::{RoleVec, UserRole};
    use praeco_rs::web::{FromRef, Json, Path, State, TraceId, WebRouter};
    use praeco_rs::{ServiceRegistry, build_service_stack_with_registry};
    use serde::Deserialize;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tower::ServiceExt;

    #[derive(Clone)]
    struct TenantBanner(String);

    type RequestCounter = Arc<AtomicU64>;

    #[derive(Clone)]
    struct PortalState {
        banner: TenantBanner,
        counter: RequestCounter,
    }

    impl FromRef<PortalState> for TenantBanner {
        fn from_ref(input: &PortalState) -> Self {
            input.banner.clone()
        }
    }

    impl FromRef<PortalState> for RequestCounter {
        fn from_ref(input: &PortalState) -> Self {
            Arc::clone(&input.counter)
        }
    }

    #[derive(Deserialize)]
    struct IncrementPayload {
        delta: u64,
    }

    async fn read_item(
        State(banner): State<TenantBanner>,
        State(counter): State<RequestCounter>,
        Path(id): Path<u64>,
        TraceId(trace_id): TraceId,
    ) -> (StatusCode, Json<serde_json::Value>) {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "banner": banner.0,
                "id": id,
                "count": counter.load(Ordering::SeqCst),
                "trace_id": trace_id,
            })),
        )
    }

    async fn increment_counter(
        State(counter): State<RequestCounter>,
        Json(body): Json<IncrementPayload>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let updated = counter.fetch_add(body.delta, Ordering::SeqCst) + body.delta;
        (StatusCode::OK, Json(serde_json::json!({ "count": updated })))
    }

    ensure_crypto_provider();

    let portal_state = PortalState {
        banner: TenantBanner("sovereign-eu".to_string()),
        counter: Arc::new(AtomicU64::new(5)),
    };

    let router = WebRouter::new()
        .get_with_waf_and_roles(
            "/items/{id}",
            "/items/*",
            "^/items/[0-9]+$",
            &["Viewer", "Admin"],
            read_item,
        )?
        .post_with_roles("/items/bump", &["Admin"], increment_counter)?
        .with_state(portal_state);

    let mut registry = ServiceRegistry::new();
    registry.register_web("stateful_portal", router)?;

    // 1. Standalone `service = "Web"` inheriting WAF + RBAC rules from WebRouter
    let toml_web = r#"
        [[Server]]
        name = "stateful_web"
        ip = "127.0.0.1"
        port = 18096
        protocol = "http"
        authentication = "None"
        service = "Web"
        web_handler = "stateful_portal"
        enabled = true

        [Server.Layers]
        enabled = ["TraceId", "PathSanitizer", "Inspection", "Rbac"]
    "#;
    let mut cfg_web: Config = toml::from_str(toml_web)?;
    cfg_web.servers[0].finalize_with_registry(Some(&registry))?;
    let web_stack = build_service_stack_with_registry(&Arc::new(cfg_web.servers[0].clone()), &registry)?;

    let mut viewer_roles = RoleVec::<6>::new();
    viewer_roles.push(UserRole("Viewer".to_string()));
    let viewer_roles = Arc::new(viewer_roles);

    let mut admin_roles = RoleVec::<6>::new();
    admin_roles.push(UserRole("Admin".to_string()));
    let admin_roles = Arc::new(admin_roles);

    // Anonymous POST -> 403 by inherited RBAC
    let req_anon_post = Request::builder()
        .method(Method::POST)
        .uri("/items/bump")
        .body(
            Full::new(Bytes::from_static(br#"{"delta":3}"#))
                .map_err(SrvError::from)
                .boxed(),
        )?;
    assert_eq!(
        web_stack.clone().oneshot(req_anon_post).await?.status(),
        StatusCode::FORBIDDEN
    );

    // WAF blocks non-numeric `/items/abc` even for Viewer -> 403
    let mut req_waf = Request::builder()
        .method(Method::GET)
        .uri("/items/abc")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    req_waf.extensions_mut().insert(Arc::clone(&viewer_roles));
    assert_eq!(
        web_stack.clone().oneshot(req_waf).await?.status(),
        StatusCode::FORBIDDEN
    );

    // Admin bumps counter from 5 -> 8
    let mut req_bump = Request::builder()
        .method(Method::POST)
        .uri("/items/bump")
        .body(
            Full::new(Bytes::from_static(br#"{"delta":3}"#))
                .map_err(SrvError::from)
                .boxed(),
        )?;
    req_bump.extensions_mut().insert(Arc::clone(&admin_roles));
    let bump_resp = web_stack.clone().oneshot(req_bump).await?;
    assert_eq!(bump_resp.status(), StatusCode::OK);
    let bump_json: serde_json::Value =
        serde_json::from_slice(&bump_resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(bump_json["count"], 8);

    // 2. Also mount the exact same stateful service via `backend_type = "web"` inside `Router`
    let toml_router = r#"
        [[Server]]
        name = "stateful_router"
        ip = "127.0.0.1"
        port = 18097
        protocol = "http"
        authentication = "None"
        service = "Router"
        enabled = true

        [Server.Layers]
        enabled = ["TraceId", "PathSanitizer", "Rbac"]

        [Server.rbac]
        "GET /items/*" = ["Viewer", "Admin"]

        [Server.ReverseRoutes."/items/"]
        backend_type = "web"
        handler = "stateful_portal"
        strip_prefix = false
    "#;
    let mut cfg_router: Config = toml::from_str(toml_router)?;
    cfg_router.servers[0].finalize_with_registry(Some(&registry))?;
    let router_stack =
        build_service_stack_with_registry(&Arc::new(cfg_router.servers[0].clone()), &registry)?;

    let mut req_get = Request::builder()
        .method(Method::GET)
        .uri("/items/99")
        .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())?;
    req_get.extensions_mut().insert(Arc::clone(&viewer_roles));
    let get_resp = router_stack.oneshot(req_get).await?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_json: serde_json::Value =
        serde_json::from_slice(&get_resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(get_json["banner"], "sovereign-eu");
    assert_eq!(get_json["id"], 99);
    assert_eq!(get_json["count"], 8);
    assert!(get_json["trace_id"].as_str().is_some());

    Ok(())
}
