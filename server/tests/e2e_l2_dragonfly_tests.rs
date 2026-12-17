//! Live E2E & Chaos Integration Tests against a real Dragonfly server (`L2Cache.md` Abschnitt 10.7).
//!
//! All tests are `#[ignore]` so regular `cargo test` remains fast and hermetic without containers.
//! To run against a local Dragonfly instance:
//! ```bash
//! ./start_dragonfly.sh start
//! cargo test -p praeco-rs --features cache-l2-chaos --test e2e_l2_dragonfly_tests -- --ignored --nocapture
//! ./start_dragonfly.sh stop
//! ```

#![cfg(feature = "cache-l2-dragonfly")]

use std::net::SocketAddr;
use std::sync::{
    Arc, Once,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Uri, header};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use praeco_rs::{
    BoxedCloneService, SharedResponseCache, build_service_stack, build_service_stack_with_cache,
    configuration::{Config, GlobalCacheConfig, L2CacheConfig, ServerConfig},
    configure_global_response_cache, global_response_cache,
    middleware::{L2CacheBackend, L2CircuitState, admin::handle_admin_request},
    reconcile_global_l2_cache, shutdown_global_l2_cache,
};

static INIT_CRYPTO: Once = Once::new();
static E2E_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn ensure_crypto_provider() {
    INIT_CRYPTO.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        praeco_rs::middleware::admin::init_process_start_time();
    });
}

fn dragonfly_url() -> String {
    std::env::var("PRAECO_TEST_DRAGONFLY_URL")
        .unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string())
}

fn dragonfly_plain_host_port() -> (String, u16) {
    let raw = dragonfly_url();
    if let Ok(parsed) = url::Url::parse(&raw) {
        let host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
        let port = parsed.port().unwrap_or(6379);
        return (host, port);
    }
    ("127.0.0.1".to_string(), 6379)
}

fn make_l2_config(url: String, key_prefix: String) -> L2CacheConfig {
    let mut cfg = L2CacheConfig::default();
    cfg.enabled = true;
    cfg.url = url;
    cfg.key_prefix = key_prefix;
    cfg.read_timeout_ms = 50;
    cfg.write_timeout_ms = 100;
    cfg.connect_timeout_ms = 500;
    cfg.l1_max_ttl_seconds = 5;
    cfg.write_flush_ms = 5;
    cfg
}

fn make_global_cache_config(l2: L2CacheConfig) -> GlobalCacheConfig {
    let mut cfg = GlobalCacheConfig::default();
    cfg.enabled = true;
    cfg.max_bytes = 4 * 1024 * 1024;
    cfg.default_ttl_seconds = 30;
    cfg.max_entry_bytes = 256 * 1024;
    cfg.max_request_body_bytes = 64 * 1024;
    cfg.respect_cache_control = true;
    cfg.expose_cache_header = true;
    cfg.l2 = Some(l2);
    cfg
}

fn parse_server_config(toml_str: &str) -> Arc<ServerConfig> {
    ensure_crypto_provider();
    let mut cfg: Config = toml::from_str(toml_str).expect("valid server TOML");
    for srv in &mut cfg.servers {
        srv.finalize().expect("ServerConfig::finalize must succeed");
    }
    Arc::new(cfg.servers.into_iter().next().expect("at least one [[Server]]"))
}

async fn spawn_counting_upstream()
-> Result<(SocketAddr, Arc<AtomicUsize>, CancellationToken), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let cancel = CancellationToken::new();

    let hits_loop = Arc::clone(&hits);
    let cancel_loop = cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_loop.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let hits_conn = Arc::clone(&hits_loop);
                    tokio::spawn(async move {
                        let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                            let hits_req = Arc::clone(&hits_conn);
                            let method = req.method().clone();
                            let path_q = req
                                .uri()
                                .path_and_query()
                                .map(|pq| pq.as_str().to_string())
                                .unwrap_or_else(|| req.uri().path().to_string());
                            async move {
                                let n = hits_req.fetch_add(1, Ordering::SeqCst) + 1;
                                if method == Method::POST {
                                    return Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header(header::CONTENT_TYPE, "application/json")
                                            .body(Full::new(Bytes::from(format!(r#"{{"mutated":{n}}}"#))))
                                            .unwrap(),
                                    );
                                }
                                Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(format!(
                                            r#"{{"path":"{path_q}","seq":{n}}}"#
                                        ))))
                                        .unwrap(),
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

    Ok((addr, hits, cancel))
}

async fn wait_l2_healthy(backend: &dyn L2CacheBackend, label: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let snap = backend.status_snapshot();
            if snap.actor_health == "ok" && snap.invalidation_connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{label}: L2 backend did not become healthy in time: {:?}",
            backend.status_snapshot()
        )
    });
}

async fn cleanup_dragonfly_prefix(url: &str, prefix: &str) {
    let Ok(client) = redis::Client::open(url) else {
        return;
    };
    let Ok(mut conn) = client.get_multiplexed_async_connection().await else {
        return;
    };
    let pattern = format!("{prefix}:*");
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(&pattern)
        .query_async(&mut conn)
        .await
        .unwrap_or_default();
    if !keys.is_empty() {
        let _: Result<(), _> = redis::cmd("DEL").arg(&keys).exec_async(&mut conn).await;
    }
}

async fn call_stack(
    stack: &BoxedCloneService,
    method: Method,
    uri: &str,
) -> (StatusCode, Option<String>, Bytes) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "e2e.praeco.local")
        .body(Empty::<Bytes>::new().map_err(praeco_rs::SrvError::from).boxed())
        .unwrap();
    let resp = stack
        .clone()
        .oneshot(req)
        .await
        .expect("stack request must not error");
    let status = resp.status();
    let cache_hdr = resp
        .headers()
        .get("x-praeco-cache")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, cache_hdr, body)
}

#[tokio::test]
#[ignore = "requires running Dragonfly instance (./start_dragonfly.sh start)"]
async fn test_e2e_dragonfly_multi_node_sharing_pttl_pubsub_and_admin_purge()
-> Result<(), Box<dyn std::error::Error>> {
    let _serial = E2E_LOCK.lock().await;
    ensure_crypto_provider();
    shutdown_global_l2_cache().await;
    configure_global_response_cache(None);

    let url = dragonfly_url();
    let prefix = format!("praeco_e2e_{}", uuid::Uuid::new_v4().simple());
    cleanup_dragonfly_prefix(&url, &prefix).await;

    let (upstream_addr, upstream_hits, cancel_upstream) = spawn_counting_upstream().await?;

    let mut l2_a = make_l2_config(url.clone(), prefix.clone());
    l2_a.l1_max_ttl_seconds = 5;
    let global_cfg_a = make_global_cache_config(l2_a);

    let mut l2_b = make_l2_config(url.clone(), prefix.clone());
    l2_b.l1_max_ttl_seconds = 5;
    let global_cfg_b = make_global_cache_config(l2_b.clone());

    reconcile_global_l2_cache(Some(&global_cfg_a)).await;
    let (cache_b, backend_b) =
        SharedResponseCache::connect_with_dragonfly_l2(global_cfg_b, l2_b).await?;

    let make_srv_cfg = |name: &str| {
        parse_server_config(&format!(
            r#"
            [[Server]]
            name = "{name}"
            ip = "127.0.0.1"
            port = 8443
            protocol = "http"
            service = "Router"
            authentication = "None"

            [Server.RouterParams]
            protocol = "http"
            authentication = "None"

            [Server.ReverseRoutes."/"]
            backend_type = "rest"
            upstreams = ["http://{upstream_addr}"]

            [Server.Layers]
            enabled = ["TraceId", "Cache"]

            [Server.Layers.Cache]
            namespace = "e2e_shared_ns"

            [Server.Layers.Cache.rules."GET /api/items"]
            ttl_seconds = 20
            scope = "public"

            [Server.Layers.Cache.invalidations]
            "POST /api/mutate" = ["e2e_shared_ns"]
        "#
        ))
    };

    let srv_a = make_srv_cfg("e2e_node_a");
    let srv_b = make_srv_cfg("e2e_node_b");
    let stack_a = build_service_stack(&srv_a)?;
    let stack_b = build_service_stack_with_cache(&srv_b, cache_b)?;

    let backend_a = Arc::clone(
        global_response_cache()
            .l2_backend()
            .expect("Node A global L2 backend active"),
    );
    wait_l2_healthy(backend_a.as_ref(), "Node A").await;
    wait_l2_healthy(backend_b.as_ref(), "Node B").await;

    // 1. Node A populates L1 + Dragonfly L2
    let (st1, ch1, b1) = call_stack(&stack_a, Method::GET, "/api/items").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(ch1.as_deref(), Some("MISS"));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // Allow micro-batch flush (5 ms) + check Node B gets HIT-L2 -> HIT without hitting upstream
    tokio::time::sleep(Duration::from_millis(60)).await;
    let (st2, ch2, b2) = call_stack(&stack_b, Method::GET, "/api/items").await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(ch2.as_deref(), Some("HIT-L2"));
    assert_eq!(b1, b2);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 2nd call on Node B is a synchronous L1 HIT
    let (st3, ch3, b3) = call_stack(&stack_b, Method::GET, "/api/items").await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(ch3.as_deref(), Some("HIT"));
    assert_eq!(b3, b1);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // Verify key exists in Dragonfly with valid PTTL (<= 20_000 ms, > 100 ms)
    let client = redis::Client::open(url.as_str())?;
    let mut rconn = client.get_multiplexed_async_connection().await?;
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("{prefix}:v1:e:*"))
        .query_async(&mut rconn)
        .await?;
    assert!(!keys.is_empty(), "Dragonfly must store PRC2 entry key");
    let pttl: i64 = redis::cmd("PTTL")
        .arg(&keys[0])
        .query_async(&mut rconn)
        .await?;
    assert!(
        (100..=20_000).contains(&pttl),
        "Unexpected Dragonfly PTTL {pttl}ms"
    );

    // 2. Mutation on Node A broadcasts live Pub/Sub invalidation to Node B
    let (m_st, _, _) = call_stack(&stack_a, Method::POST, "/api/mutate").await;
    assert_eq!(m_st, StatusCode::OK);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    let (mut post_mut_st, mut post_mut_ch, mut post_mut_body) =
        (StatusCode::OK, None, Bytes::new());
    let mut observed_invalidation = false;
    for _ in 0..40 {
        let (st, ch, body) = call_stack(&stack_b, Method::GET, "/api/items").await;
        if ch.as_deref() == Some("MISS") {
            post_mut_st = st;
            post_mut_ch = ch;
            post_mut_body = body;
            observed_invalidation = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        observed_invalidation,
        "Node B must receive Dragonfly Pub/Sub invalidation from Node A POST mutation"
    );
    assert_eq!(post_mut_st, StatusCode::OK);
    assert_eq!(post_mut_ch.as_deref(), Some("MISS"));
    assert_ne!(post_mut_body, b1);

    // Allow Node B's write to flush, then verify Node A reads HIT-L2 of updated value
    tokio::time::sleep(Duration::from_millis(60)).await;
    let (a_st, a_ch, a_body) = call_stack(&stack_a, Method::GET, "/api/items").await;
    assert_eq!(a_st, StatusCode::OK);
    assert_eq!(a_ch.as_deref(), Some("HIT-L2"));
    assert_eq!(a_body, post_mut_body);

    // 3. Admin POST /status?action=purge_cache propagates to Node B via Dragonfly Pub/Sub
    let purge_uri: Uri = "https://127.0.0.1:8443/status?action=purge_cache&namespace=e2e_shared_ns"
        .parse()?;
    let mut admin_headers = HeaderMap::new();
    admin_headers.insert(header::ORIGIN, header::HeaderValue::from_static("https://127.0.0.1:8443"));
    admin_headers.insert("sec-fetch-site", header::HeaderValue::from_static("same-origin"));
    let purge_resp = handle_admin_request(&purge_uri, &Method::POST, &admin_headers, Some(&srv_a));
    assert_eq!(purge_resp.status(), StatusCode::OK);

    let mut purged_on_b = false;
    for _ in 0..40 {
        let (st, ch, _) = call_stack(&stack_b, Method::GET, "/api/items").await;
        if st == StatusCode::OK && ch.as_deref() == Some("MISS") {
            purged_on_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        purged_on_b,
        "Admin purge_cache on Node A must invalidate Node B via Dragonfly Pub/Sub"
    );

    backend_b.shutdown().await;
    shutdown_global_l2_cache().await;
    configure_global_response_cache(None);
    cancel_upstream.cancel();
    cleanup_dragonfly_prefix(&url, &prefix).await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires running Dragonfly instance (./start_dragonfly.sh start)"]
async fn test_e2e_dragonfly_tls_and_mtls_with_test_pki_aws_lc_rs()
-> Result<(), Box<dyn std::error::Error>> {
    let _serial = E2E_LOCK.lock().await;
    ensure_crypto_provider();

    let pki = common::test_pki::TestPki::new();
    let (df_host, df_port) = dragonfly_plain_host_port();
    let target_addr = format!("{df_host}:{df_port}");

    // Build rustls mTLS acceptor (relay_ca verifies client cert, presents relay_server cert)
    let mut client_roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&pki.relay_ca_pem)? {
        client_roots.add(cert?)?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::clone(&provider),
    )
    .build()?;
    let srv_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(&pki.relay_server_pem)?
            .collect::<Result<Vec<_>, _>>()?;
    let srv_key = PrivateKeyDer::from_pem_file(&pki.relay_server_key)?;
    let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()?
    .with_client_cert_verifier(verifier)
    .with_single_cert(srv_certs, srv_key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_port = tls_listener.local_addr()?.port();
    let cancel_proxy = CancellationToken::new();
    let cancel_proxy_loop = cancel_proxy.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_proxy_loop.cancelled() => break,
                accepted = tls_listener.accept() => {
                    let Ok((inbound, _)) = accepted else { break };
                    let acc = acceptor.clone();
                    let target = target_addr.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls_stream) = acc.accept(inbound).await else {
                            return;
                        };
                        let Ok(mut upstream) = TcpStream::connect(&target).await else {
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut upstream).await;
                    });
                }
            }
        }
    });

    let plain_url = dragonfly_url();
    let prefix = format!("praeco_mtls_{}", uuid::Uuid::new_v4().simple());
    cleanup_dragonfly_prefix(&plain_url, &prefix).await;

    let tls_url = format!("rediss://localhost:{tls_port}/0");

    // 1. Negative test: missing client cert cannot satisfy mTLS acceptor
    let mut bad_l2 = make_l2_config(tls_url.clone(), prefix.clone());
    bad_l2.tls_ca_file = Some(common::test_pki::TestPki::s(&pki.relay_ca_pem).to_string());
    bad_l2.connect_timeout_ms = 200;
    let (_bad_cache, bad_backend) =
        SharedResponseCache::connect_with_dragonfly_l2(make_global_cache_config(bad_l2.clone()), bad_l2)
            .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_ne!(
        bad_backend.status_snapshot().actor_health,
        "ok",
        "Client without mTLS cert must not reach healthy L2 over mTLS proxy"
    );
    bad_backend.shutdown().await;

    // 2. Positive test: two Praeco nodes with CA + mTLS client cert share cache through rediss://
    let (upstream_addr, upstream_hits, cancel_upstream) = spawn_counting_upstream().await?;

    let make_mtls_l2 = || {
        let mut cfg = make_l2_config(tls_url.clone(), prefix.clone());
        cfg.tls_ca_file = Some(common::test_pki::TestPki::s(&pki.relay_ca_pem).to_string());
        cfg.tls_cert_file =
            Some(common::test_pki::TestPki::s(&pki.praeco_client_pem).to_string());
        cfg.tls_key_file = Some(common::test_pki::TestPki::s(&pki.praeco_client_key).to_string());
        cfg
    };

    let (cache_a, backend_a) = SharedResponseCache::connect_with_dragonfly_l2(
        make_global_cache_config(make_mtls_l2()),
        make_mtls_l2(),
    )
    .await?;
    let (cache_b, backend_b) = SharedResponseCache::connect_with_dragonfly_l2(
        make_global_cache_config(make_mtls_l2()),
        make_mtls_l2(),
    )
    .await?;

    wait_l2_healthy(backend_a.as_ref(), "mTLS Node A").await;
    wait_l2_healthy(backend_b.as_ref(), "mTLS Node B").await;

    let make_srv = |name: &str| {
        parse_server_config(&format!(
            r#"
            [[Server]]
            name = "{name}"
            ip = "127.0.0.1"
            port = 8443
            protocol = "http"
            service = "Router"
            authentication = "None"

            [Server.RouterParams]
            protocol = "http"
            authentication = "None"

            [Server.ReverseRoutes."/"]
            backend_type = "rest"
            upstreams = ["http://{upstream_addr}"]

            [Server.Layers]
            enabled = ["TraceId", "Cache"]

            [Server.Layers.Cache]
            namespace = "mtls_ns"

            [Server.Layers.Cache.rules."GET /api/secret-safe"]
            ttl_seconds = 30
            scope = "public"
        "#
        ))
    };

    let stack_a = build_service_stack_with_cache(&make_srv("mtls_a"), Arc::clone(&cache_a))?;
    let stack_b = build_service_stack_with_cache(&make_srv("mtls_b"), Arc::clone(&cache_b))?;

    let (st1, ch1, b1) = call_stack(&stack_a, Method::GET, "/api/secret-safe").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(ch1.as_deref(), Some("MISS"));

    tokio::time::sleep(Duration::from_millis(60)).await;
    let (st2, ch2, b2) = call_stack(&stack_b, Method::GET, "/api/secret-safe").await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(ch2.as_deref(), Some("HIT-L2"));
    assert_eq!(b1, b2);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // Broadcast invalidation over mTLS Pub/Sub
    cache_a.invalidate_namespace("mtls_ns");
    let mut b_invalidated = false;
    for _ in 0..40 {
        let (_, ch, _) = call_stack(&stack_b, Method::GET, "/api/secret-safe").await;
        if ch.as_deref() == Some("MISS") {
            b_invalidated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(b_invalidated, "mTLS Pub/Sub invalidation must propagate");

    backend_a.shutdown().await;
    backend_b.shutdown().await;
    cancel_upstream.cancel();
    cancel_proxy.cancel();
    cleanup_dragonfly_prefix(&plain_url, &prefix).await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires running Dragonfly instance (./start_dragonfly.sh start)"]
async fn test_e2e_dragonfly_outage_circuit_breaker_zero_5xx_and_k07_restart_resync()
-> Result<(), Box<dyn std::error::Error>> {
    let _serial = E2E_LOCK.lock().await;
    ensure_crypto_provider();

    let (df_host, df_port) = dragonfly_plain_host_port();
    let target_addr = format!("{df_host}:{df_port}");

    // Fault-injection TCP proxy supporting instantaneous connection severance
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_port = proxy_listener.local_addr()?.port();
    let outage = Arc::new(AtomicBool::new(false));
    let (kill_tx, _) = broadcast::channel::<()>(16);
    let cancel_proxy = CancellationToken::new();

    {
        let outage_loop = Arc::clone(&outage);
        let kill_loop = kill_tx.clone();
        let cancel_loop = cancel_proxy.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_loop.cancelled() => break,
                    accepted = proxy_listener.accept() => {
                        let Ok((mut inbound, _)) = accepted else { break };
                        if outage_loop.load(Ordering::Acquire) {
                            drop(inbound);
                            continue;
                        }
                        let target = target_addr.clone();
                        let mut kill_rx = kill_loop.subscribe();
                        tokio::spawn(async move {
                            let Ok(mut outbound) = TcpStream::connect(&target).await else {
                                return;
                            };
                            let (mut ri, mut wi) = inbound.split();
                            let (mut ro, mut wo) = outbound.split();
                            tokio::select! {
                                _ = tokio::io::copy(&mut ri, &mut wo) => {}
                                _ = tokio::io::copy(&mut ro, &mut wi) => {}
                                _ = kill_rx.recv() => {
                                    let _ = wi.shutdown().await;
                                    let _ = wo.shutdown().await;
                                }
                            }
                        });
                    }
                }
            }
        });
    }

    let plain_url = dragonfly_url();
    let prefix = format!("praeco_chaos_{}", uuid::Uuid::new_v4().simple());
    cleanup_dragonfly_prefix(&plain_url, &prefix).await;

    let (upstream_addr, upstream_hits, cancel_upstream) = spawn_counting_upstream().await?;

    let proxy_url = format!("redis://127.0.0.1:{proxy_port}/0");
    let make_chaos_l2 = || {
        let mut cfg = make_l2_config(proxy_url.clone(), prefix.clone());
        cfg.read_timeout_ms = 25;
        cfg.write_timeout_ms = 40;
        cfg.connect_timeout_ms = 120;
        cfg.cb_failure_threshold = 3;
        cfg.cb_open_seconds = 1;
        cfg.l1_max_ttl_seconds = 30;
        cfg
    };

    let (cache_a, backend_a) = SharedResponseCache::connect_with_dragonfly_l2(
        make_global_cache_config(make_chaos_l2()),
        make_chaos_l2(),
    )
    .await?;
    let (cache_b, backend_b) = SharedResponseCache::connect_with_dragonfly_l2(
        make_global_cache_config(make_chaos_l2()),
        make_chaos_l2(),
    )
    .await?;

    wait_l2_healthy(backend_a.as_ref(), "Chaos Node A").await;
    wait_l2_healthy(backend_b.as_ref(), "Chaos Node B").await;

    let make_srv = |name: &str| {
        parse_server_config(&format!(
            r#"
            [[Server]]
            name = "{name}"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Router"
            authentication = "None"

            [Server.RouterParams]
            protocol = "http"
            authentication = "None"

            [Server.ReverseRoutes."/"]
            backend_type = "rest"
            upstreams = ["http://{upstream_addr}"]

            [Server.Layers]
            enabled = ["TraceId", "Cache"]

            [Server.Layers.Cache]
            namespace = "chaos_ns"

            [Server.Layers.Cache.rules."GET /api/resilient*"]
            ttl_seconds = 60
            scope = "public"
        "#
        ))
    };

    let stack_a = build_service_stack_with_cache(&make_srv("chaos_a"), Arc::clone(&cache_a))?;
    #[cfg_attr(not(feature = "cache-l2-chaos"), allow(unused_variables))]
    let stack_b = build_service_stack_with_cache(&make_srv("chaos_b"), Arc::clone(&cache_b))?;

    // Phase 1: Advance remote generation to >= 5 before caching so K-07 restart drop is nontrivial
    for _ in 0..5 {
        cache_b.invalidate_namespace("chaos_ns");
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (st1, ch1, pre_body) = call_stack(&stack_a, Method::GET, "/api/resilient").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(ch1.as_deref(), Some("MISS"));
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Warm check
    let (st_hit, ch_hit, _) = call_stack(&stack_a, Method::GET, "/api/resilient").await;
    assert_eq!(st_hit, StatusCode::OK);
    assert_eq!(ch_hit.as_deref(), Some("HIT"));

    // Phase 2: Sever Dragonfly connections under concurrent cache-miss load -> 0% 5xx, CB opens
    outage.store(true, Ordering::Release);
    let _ = kill_tx.send(());

    let mut handles = Vec::new();
    for i in 0..40 {
        let st = stack_a.clone();
        handles.push(tokio::spawn(async move {
            let path = format!("/api/resilient?miss_id={i}");
            call_stack(&st, Method::GET, &path).await
        }));
    }
    for h in handles {
        let (st, _, _) = h.await?;
        assert_eq!(st, StatusCode::OK, "Fail-open during Dragonfly outage must return 0% 5xx");
    }

    // Circuit breaker must trip Open (either during concurrent burst or immediately on next probes)
    for idx in 100..110 {
        if backend_a.circuit_state() == L2CircuitState::Open {
            break;
        }
        let path = format!("/api/resilient?probe_open={idx}");
        let (st, _, _) = call_stack(&stack_a, Method::GET, &path).await;
        assert_eq!(st, StatusCode::OK);
    }
    assert_eq!(
        backend_a.circuit_state(),
        L2CircuitState::Open,
        "Circuit breaker must open cleanly during sustained Dragonfly outage"
    );

    // Phase 3: Simulate Dragonfly in-memory restart (generations reset from >=5 back to 0, K-07)
    cleanup_dragonfly_prefix(&plain_url, &prefix).await;
    outage.store(false, Ordering::Release);

    // Allow cb_open_seconds (1s) + Pub/Sub exponential backoff reconnect + resync
    let mut recovered = false;
    for probe_i in 0..80 {
        // Trigger half-open probe reads periodically once cb_open_seconds elapses
        let _ = call_stack(&stack_a, Method::GET, &format!("/api/resilient?recover={probe_i}")).await;
        let snap_a = backend_a.status_snapshot();
        if snap_a.circuit_state == L2CircuitState::Closed && snap_a.actor_health == "ok" {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(recovered, "Node A must automatically recover L2 circuit and Pub/Sub after restart");
    wait_l2_healthy(backend_b.as_ref(), "Chaos Node B post-recovery").await;

    // K-07 verification: stale pre-restart L1 entry on Node A was invalidated on resync (0 != 5)
    let mut k07_resynced = false;
    for _ in 0..40 {
        let (st, ch, body) = call_stack(&stack_a, Method::GET, "/api/resilient").await;
        assert_eq!(st, StatusCode::OK);
        if ch.as_deref() == Some("MISS") && body != pre_body {
            k07_resynced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        k07_resynced,
        "K-07 reconnect resync must invalidate Node A L1 when remote Dragonfly generation resets to 0"
    );

    // Phase 4: otp-actor crash injection recovery under live Dragonfly traffic
    #[cfg(feature = "cache-l2-chaos")]
    {
        backend_a.simulate_writer_crash().await?;
        backend_a.simulate_invalidation_crash().await?;

        let mut chaos_handles = Vec::new();
        for i in 200..220 {
            let st = stack_a.clone();
            chaos_handles.push(tokio::spawn(async move {
                call_stack(&st, Method::GET, &format!("/api/resilient?actor_crash={i}")).await
            }));
        }
        for h in chaos_handles {
            let (st, _, _) = h.await?;
            assert_eq!(st, StatusCode::OK);
        }

        wait_l2_healthy(backend_a.as_ref(), "Chaos Node A after simulate_crash").await;

        let (st_after, ch_after, body_after) =
            call_stack(&stack_a, Method::GET, "/api/resilient?post_crash=1").await;
        assert_eq!(st_after, StatusCode::OK);
        assert_eq!(ch_after.as_deref(), Some("MISS"));

        tokio::time::sleep(Duration::from_millis(60)).await;
        let (st_b, ch_b, body_b) =
            call_stack(&stack_b, Method::GET, "/api/resilient?post_crash=1").await;
        assert_eq!(st_b, StatusCode::OK);
        assert_eq!(ch_b.as_deref(), Some("HIT-L2"));
        assert_eq!(body_b, body_after);
    }

    let _ = upstream_hits.load(Ordering::Relaxed);
    backend_a.shutdown().await;
    backend_b.shutdown().await;
    cancel_upstream.cancel();
    cancel_proxy.cancel();
    cleanup_dragonfly_prefix(&plain_url, &prefix).await;
    Ok(())
}

// ============================================================================
//  4. Live 2-OS-Process Praeco Cluster E2E (Real Binary Processes + Dragonfly)
// ============================================================================

#[cfg(feature = "cli")]
struct ChildProcessGuard {
    child: Option<std::process::Child>,
    cfg_path: std::path::PathBuf,
    log_path: std::path::PathBuf,
}

#[cfg(feature = "cli")]
impl ChildProcessGuard {
    fn spawn(
        cfg_content: &str,
        tag: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let tmp_dir = std::env::temp_dir();
        let id = uuid::Uuid::new_v4().simple().to_string();
        let cfg_path = tmp_dir.join(format!("praeco_e2e_{tag}_{id}.toml"));
        let log_path = tmp_dir.join(format!("praeco_e2e_{tag}_{id}.log"));
        std::fs::write(&cfg_path, cfg_content)?;

        let stdout_file = std::fs::File::create(&log_path)?;
        let stderr_file = stdout_file.try_clone()?;

        let child = std::process::Command::new(env!("CARGO_BIN_EXE_praeco-rs"))
            .arg(&cfg_path)
            .env("RUST_LOG", "warn")
            .stdout(stdout_file)
            .stderr(stderr_file)
            .spawn()?;

        Ok(Self {
            child: Some(child),
            cfg_path,
            log_path,
        })
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().map_or(0, std::process::Child::id)
    }

    fn read_log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

#[cfg(feature = "cli")]
impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_file(&self.cfg_path);
        let _ = std::fs::remove_file(&self.log_path);
    }
}

#[cfg(feature = "cli")]
fn reserve_free_port() -> Result<u16, Box<dyn std::error::Error>> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

#[cfg(feature = "cli")]
async fn http1_request(
    addr: SocketAddr,
    method: Method,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
) -> Result<(StatusCode, HeaderMap, Bytes), Box<dyn std::error::Error>> {
    let stream = TcpStream::connect(addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(header::HOST, addr.to_string());
    for (name, val) in extra_headers {
        builder = builder.header(*name, *val);
    }
    let req = builder.body(Empty::<Bytes>::new())?;

    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((status, headers, body))
}

#[cfg(feature = "cli")]
async fn wait_process_l2_healthy(addr: SocketAddr, label: &str, guard: &ChildProcessGuard) {
    let mut last_seen = String::from("<no response yet>");
    let res = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match http1_request(addr, Method::GET, "/_admin/status", &[]).await {
                Ok((StatusCode::OK, _, body)) => {
                    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body) {
                        let l2 = &json["cache"]["l2"];
                        if l2["actor_health"] == "ok"
                            && l2["invalidation_connected"] == true
                            && l2["circuit_state"] == "Closed"
                        {
                            return;
                        }
                        last_seen = format!("HTTP 200 l2={l2}");
                    } else {
                        last_seen =
                            format!("HTTP 200 non-JSON: {}", String::from_utf8_lossy(&body));
                    }
                }
                Ok((st, _, body)) => {
                    last_seen = format!("HTTP {st}: {}", String::from_utf8_lossy(&body));
                }
                Err(err) => {
                    last_seen = format!("connect/request error: {err}");
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;

    if res.is_err() {
        panic!(
            "{label} (pid={}) L2 did not become healthy in time.\nLast response: {last_seen}\n--- process log ---\n{}",
            guard.pid(),
            guard.read_log()
        );
    }
}

#[cfg(feature = "cli")]
#[tokio::test]
#[ignore = "Requires running Dragonfly container (./start_dragonfly.sh start)"]
async fn test_e2e_dragonfly_two_real_praeco_processes_sharing_pubsub_and_purge()
-> Result<(), Box<dyn std::error::Error>> {
    let _guard = E2E_LOCK.lock().await;
    ensure_crypto_provider();

    let url = dragonfly_url();
    let prefix = format!("praeco_e2e_2proc_{}", uuid::Uuid::new_v4().simple());
    let (upstream_addr, upstream_hits, cancel_upstream) = spawn_counting_upstream().await?;

    let port_a = reserve_free_port()?;
    let mut port_b = reserve_free_port()?;
    while port_b == port_a {
        port_b = reserve_free_port()?;
    }

    let make_proc_cfg = |name: &str, port: u16| {
        format!(
            r#"
enable_opentelemetry = false

[cache]
enabled = true
max_bytes = 4194304
default_ttl_seconds = 30
max_entry_bytes = 262144
max_request_body_bytes = 65536
respect_cache_control = true
expose_cache_header = true

[cache.l2]
enabled = true
url = "{url}"
key_prefix = "{prefix}"
read_timeout_ms = 50
write_timeout_ms = 100
connect_timeout_ms = 500
l1_max_ttl_seconds = 10
write_flush_ms = 5

[[Server]]
name = "{name}"
ip = "127.0.0.1"
port = {port}
protocol = "http"
authentication = "None"
service = "Router"
enabled = true
graceful_shutdown_timeout_seconds = 1

[Server.RouterParams]
protocol = "http"
authentication = "None"

[Server.ReverseRoutes."/_admin"]
backend_type = "admin"

[Server.ReverseRoutes."/"]
backend_type = "rest"
upstreams = ["http://{upstream_addr}"]

[Server.Layers]
enabled = ["Rbac", "Compression", "Cache"]

[Server.rbac]
"/*" = ["*"]

[Server.Layers.Cache]
namespace = "e2e_2proc_ns"

[Server.Layers.Cache.rules."GET /api/items"]
ttl_seconds = 20
scope = "public"

[Server.Layers.Cache.invalidations]
"POST /api/mutate" = ["e2e_2proc_ns"]
"#
        )
    };

    let proc_a = ChildProcessGuard::spawn(&make_proc_cfg("e2e_proc_a", port_a), "proc_a")?;
    let proc_b = ChildProcessGuard::spawn(&make_proc_cfg("e2e_proc_b", port_b), "proc_b")?;
    assert_ne!(proc_a.pid(), proc_b.pid(), "Must spawn two distinct OS processes");

    let addr_a: SocketAddr = ([127, 0, 0, 1], port_a).into();
    let addr_b: SocketAddr = ([127, 0, 0, 1], port_b).into();
    wait_process_l2_healthy(addr_a, "Process A", &proc_a).await;
    wait_process_l2_healthy(addr_b, "Process B", &proc_b).await;

    // Phase 1: Cross-process MISS -> HIT-L2 -> HIT + Prometheus metrics
    let (st1, hdr1, body1) = http1_request(addr_a, Method::GET, "/api/items", &[]).await?;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(
        hdr1.get("x-praeco-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    tokio::time::sleep(Duration::from_millis(60)).await;
    let (st2, hdr2, body2) = http1_request(addr_b, Method::GET, "/api/items", &[]).await?;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        hdr2.get("x-praeco-cache").and_then(|v| v.to_str().ok()),
        Some("HIT-L2")
    );
    assert_eq!(body2, body1);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let (st3, hdr3, body3) = http1_request(addr_b, Method::GET, "/api/items", &[]).await?;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(
        hdr3.get("x-praeco-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(body3, body1);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let (m_st, _, m_body) = http1_request(addr_b, Method::GET, "/_admin/metrics", &[]).await?;
    assert_eq!(m_st, StatusCode::OK);
    let metrics_text = String::from_utf8_lossy(&m_body);
    assert!(
        metrics_text.contains(
            r#"praeco_server_cache_requests_total{server="e2e_proc_b",outcome="hit_l2"} 1"#
        ),
        "Process B metrics must count hit_l2:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains("praeco_cache_l2_state 1"),
        "Process B metrics must report praeco_cache_l2_state 1:\n{metrics_text}"
    );

    // Phase 2: Cross-process live Pub/Sub mutation invalidation
    let (mut_st, _, _) = http1_request(addr_a, Method::POST, "/api/mutate", &[]).await?;
    assert_eq!(mut_st, StatusCode::OK);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    let mut observed_inv = false;
    let mut phase2_body = Bytes::new();
    for _ in 0..40 {
        let (st, hdr, body) = http1_request(addr_b, Method::GET, "/api/items", &[]).await?;
        if st == StatusCode::OK
            && hdr.get("x-praeco-cache").and_then(|v| v.to_str().ok()) == Some("MISS")
        {
            assert_ne!(body, body1);
            phase2_body = body;
            observed_inv = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        observed_inv,
        "Process B must observe live Dragonfly Pub/Sub invalidation from Process A mutation"
    );

    tokio::time::sleep(Duration::from_millis(60)).await;
    let (a2_st, a2_hdr, a2_body) = http1_request(addr_a, Method::GET, "/api/items", &[]).await?;
    assert_eq!(a2_st, StatusCode::OK);
    assert_eq!(
        a2_hdr.get("x-praeco-cache").and_then(|v| v.to_str().ok()),
        Some("HIT-L2")
    );
    assert_eq!(a2_body, phase2_body);

    // Phase 3: Cross-process HTTP POST /_admin/status?action=purge_cache
    let origin_a = format!("http://127.0.0.1:{port_a}");
    let (purge_st, _, _) = http1_request(
        addr_a,
        Method::POST,
        "/_admin/status?action=purge_cache&namespace=e2e_2proc_ns",
        &[("origin", &origin_a), ("sec-fetch-site", "same-origin")],
    )
    .await?;
    assert_eq!(purge_st, StatusCode::OK);

    let mut observed_purge = false;
    for _ in 0..40 {
        let (st, hdr, body) = http1_request(addr_b, Method::GET, "/api/items", &[]).await?;
        if st == StatusCode::OK
            && hdr.get("x-praeco-cache").and_then(|v| v.to_str().ok()) == Some("MISS")
        {
            assert_ne!(body, phase2_body);
            observed_purge = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        observed_purge,
        "Process B must observe cluster purge from Process A HTTP POST /_admin/status?action=purge_cache"
    );

    drop(proc_a);
    drop(proc_b);
    cancel_upstream.cancel();
    cleanup_dragonfly_prefix(&url, &prefix).await;
    Ok(())
}
