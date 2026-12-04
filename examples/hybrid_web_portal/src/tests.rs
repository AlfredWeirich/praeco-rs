//! In-process end-to-end and extractor tests for the `hybrid_web_portal` example.

use std::sync::Arc;

use bytes::Bytes;
use common::test_pki::TestPki;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{Method, Request, StatusCode, header};
use praeco_rs::{
    SrvBody, SrvError, build_rustls_config, build_service_stack_with_registry,
    configuration::{Config, Protocol, RoleVec, UserRole},
    configure_global_response_cache,
};
use tower::ServiceExt;

use crate::build_registry;

/// Keeps temporary PKI files alive for the duration of a test when local dev certs are absent.
type EphemeralCertGuard = (TestPki, tempfile::TempDir);

/// Loads `examples/hybrid_web_portal/Config.toml` hermetically: uses the workspace's
/// self-signed certs when present, or substitutes an ephemeral [`TestPki`] into a
/// temporary copy so `cargo test -p hybrid_web_portal` passes on clean checkouts.
fn load_portal_config(
    registry: &praeco_rs::ServiceRegistry,
) -> anyhow::Result<(Arc<Config>, Option<EphemeralCertGuard>)> {
    let cert_path = std::path::Path::new("../../server_certs/self_signed/praeco_public.pem");
    let key_path = std::path::Path::new("../../server_certs/self_signed/praeco_public.key");
    if cert_path.is_file() && key_path.is_file() {
        let cfg = Config::load_with_registry("Config.toml", Some(registry))?;
        return Ok((cfg, None));
    }

    let pki = TestPki::new();
    let tmp = tempfile::tempdir()?;
    let raw = std::fs::read_to_string("Config.toml")?;
    let patched = raw
        .replace(
            "../../server_certs/self_signed/praeco_public.pem",
            TestPki::s(&pki.praeco_public_pem),
        )
        .replace(
            "../../server_certs/self_signed/praeco_public.key",
            TestPki::s(&pki.praeco_public_key),
        );
    let tmp_cfg = tmp.path().join("Config.toml");
    std::fs::write(&tmp_cfg, patched)?;
    let cfg = Config::load_with_registry(
        tmp_cfg.to_str().expect("utf-8 temp config path"),
        Some(registry),
    )?;
    Ok((cfg, Some((pki, tmp))))
}

/// Constructs an HTTP request with an optional static JSON/byte payload for in-process
/// Tower `ServiceExt::oneshot` testing against the Praeco service stack.
fn make_req(method: Method, uri: &str, body: Option<&'static [u8]>) -> Request<SrvBody> {
    let srv_body = match body {
        Some(b) => Full::new(Bytes::from_static(b))
            .map_err(SrvError::from)
            .boxed(),
        None => Empty::<Bytes>::new().map_err(SrvError::from).boxed(),
    };
    Request::builder()
        .method(method)
        .uri(uri)
        .body(srv_body)
        .expect("valid request")
}

/// End-to-end in-process verification of `examples/hybrid_web_portal/Config.toml`:
/// covers both the HTTP (`:8080`) and Dual-Stack HTTPS/HTTP3 (`:8443`) listeners,
/// `static_files` + SPA fallback, `redirect`, `mock`, `web` (`WebRouter`) with
/// shared L1 cache `MISS` -> `HIT` (cross-listener) -> `POST` invalidation, `Alt-Svc`,
/// WAF `Inspection`, and RBAC `/_admin/status`.
#[tokio::test]
async fn test_hybrid_web_portal_config_and_all_routes() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    praeco_rs::middleware::admin::init_process_start_time();
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    std::env::set_current_dir(manifest_dir)?;

    let registry = build_registry()?;
    let (config, _ephemeral_pki) = load_portal_config(&registry)?;
    assert_eq!(
        config.servers.len(),
        2,
        "expected HTTP (:8080) and HTTPS/HTTP3 (:8443) servers"
    );
    configure_global_response_cache(config.cache.as_ref());

    let srv_cfg = Arc::new(config.servers[0].clone());
    let https_srv_cfg = Arc::new(config.servers[1].clone());
    assert_eq!(srv_cfg.protocol, Protocol::Http);
    assert_eq!(https_srv_cfg.protocol, Protocol::Https);
    assert_eq!(https_srv_cfg.port, Some(8443));
    let _tls = build_rustls_config(&https_srv_cfg)?;

    let stack = build_service_stack_with_registry(&srv_cfg, &registry)?;
    let https_stack = build_service_stack_with_registry(&https_srv_cfg, &registry)?;

    // 1. Static SPA root + client-side fallback `/orders` + asset `/app.js`
    let r_root = stack.clone().oneshot(make_req(Method::GET, "/", None)).await?;
    assert_eq!(r_root.status(), StatusCode::OK);
    let b_root = r_root.into_body().collect().await?.to_bytes();
    assert!(String::from_utf8_lossy(&b_root).contains("Praeco Hybrid Web Portal"));

    let r_spa = stack
        .clone()
        .oneshot(make_req(Method::GET, "/orders/42", None))
        .await?;
    assert_eq!(r_spa.status(), StatusCode::OK);

    let r_js = stack
        .clone()
        .oneshot(make_req(Method::GET, "/app.js", None))
        .await?;
    assert_eq!(r_js.status(), StatusCode::OK);
    assert_eq!(r_js.headers().get("x-praeco-cache").unwrap(), "MISS");

    // 2. Edge redirect /old -> 301 Location: /orders
    let r_old = stack
        .clone()
        .oneshot(make_req(Method::GET, "/old", None))
        .await?;
    assert_eq!(r_old.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        r_old.headers().get(header::LOCATION).unwrap(),
        "/orders"
    );

    // 3. Declarative mock stub
    let r_stub = stack
        .clone()
        .oneshot(make_req(Method::GET, "/stub", None))
        .await?;
    assert_eq!(r_stub.status(), StatusCode::OK);
    let stub_json: serde_json::Value =
        serde_json::from_slice(&r_stub.into_body().collect().await?.to_bytes())?;
    assert_eq!(stub_json["mode"], "mock");

    // 4. WebRouter API + multi-query-parameter filtering + Cache (MISS -> HIT -> POST invalidation -> MISS)
    let r_orders_1 = stack
        .clone()
        .oneshot(make_req(
            Method::GET,
            "/api/orders?tenant=acme&currency=EUR",
            None,
        ))
        .await?;
    assert_eq!(r_orders_1.status(), StatusCode::OK);
    assert_eq!(r_orders_1.headers().get("x-praeco-cache").unwrap(), "MISS");
    let orders_1: serde_json::Value =
        serde_json::from_slice(&r_orders_1.into_body().collect().await?.to_bytes())?;
    assert_eq!(orders_1["source"], "in_process_rust");
    assert_eq!(orders_1["tenant"], "acme");
    assert_eq!(orders_1["orders"].as_array().unwrap().len(), 1);

    let r_orders_hit = stack
        .clone()
        .oneshot(make_req(
            Method::GET,
            "/api/orders?tenant=acme&currency=EUR",
            None,
        ))
        .await?;
    assert_eq!(r_orders_hit.status(), StatusCode::OK);
    assert_eq!(r_orders_hit.headers().get("x-praeco-cache").unwrap(), "HIT");

    // Second listener (HTTPS/HTTP3 on :8443) advertises `Alt-Svc` for HTTP/3 and hits
    // the exact same shared L1 cache namespace (`hybrid_portal`) populated via :8080.
    let r_https_hit = https_stack
        .clone()
        .oneshot(make_req(
            Method::GET,
            "/api/orders?tenant=acme&currency=EUR",
            None,
        ))
        .await?;
    assert_eq!(r_https_hit.status(), StatusCode::OK);
    assert_eq!(r_https_hit.headers().get("x-praeco-cache").unwrap(), "HIT");
    let alt_svc = r_https_hit
        .headers()
        .get("alt-svc")
        .expect("HTTPS listener should advertise HTTP/3 via Alt-Svc")
        .to_str()?;
    assert!(
        alt_svc.contains("h3=\":8443\""),
        "expected Alt-Svc to advertise h3=\":8443\", got {alt_svc}"
    );

    // Reversed query parameter order + optional `min_amount` filter
    let r_orders_multi = stack
        .clone()
        .oneshot(make_req(
            Method::GET,
            "/api/orders?currency=EUR&min_amount=100000&tenant=acme",
            None,
        ))
        .await?;
    assert_eq!(r_orders_multi.status(), StatusCode::OK);
    let orders_multi: serde_json::Value =
        serde_json::from_slice(&r_orders_multi.into_body().collect().await?.to_bytes())?;
    assert_eq!(orders_multi["orders"].as_array().unwrap().len(), 1);
    assert_eq!(orders_multi["orders"][0]["id"], 1);

    let r_orders_filtered_out = stack
        .clone()
        .oneshot(make_req(
            Method::GET,
            "/api/orders?min_amount=200000&tenant=acme",
            None,
        ))
        .await?;
    assert_eq!(r_orders_filtered_out.status(), StatusCode::OK);
    let orders_filtered_out: serde_json::Value = serde_json::from_slice(
        &r_orders_filtered_out.into_body().collect().await?.to_bytes(),
    )?;
    assert!(orders_filtered_out["orders"].as_array().unwrap().is_empty());

    let r_post = stack
        .clone()
        .oneshot(make_req(
            Method::POST,
            "/api/orders",
            Some(br#"{"item":"TLS Token","currency":"EUR","amount_cents":9900}"#),
        ))
        .await?;
    assert_eq!(r_post.status(), StatusCode::CREATED);
    // Drain the `201 Created` body to EOF: `CacheLayer` (`InvalidateOnSuccessBody`) commits
    // the O(1) namespace generation bump only after the response stream ends without error.
    let _ = r_post.into_body().collect().await?;

    let r_orders_after = stack
        .clone()
        .oneshot(make_req(
            Method::GET,
            "/api/orders?tenant=acme&currency=EUR",
            None,
        ))
        .await?;
    assert_eq!(r_orders_after.status(), StatusCode::OK);
    assert_eq!(r_orders_after.headers().get("x-praeco-cache").unwrap(), "MISS");
    let orders_after: serde_json::Value =
        serde_json::from_slice(&r_orders_after.into_body().collect().await?.to_bytes())?;
    assert_eq!(orders_after["orders"].as_array().unwrap().len(), 2);

    // 5. Inspection WAF rejects unlisted paths, missing mandatory `tenant`, invalid values, and unknown keys (403)
    for blocked_uri in [
        "/unlisted",
        "/api/orders",
        "/api/orders?currency=EUR",
        "/api/orders?tenant=acme&currency=INVALID",
        "/api/orders?tenant=acme&unknown=1",
        "/api/orders?tenant=acme&tenant=globex",
    ] {
        let r_waf = stack
            .clone()
            .oneshot(make_req(Method::GET, blocked_uri, None))
            .await?;
        assert_eq!(
            r_waf.status(),
            StatusCode::FORBIDDEN,
            "expected Inspection WAF 403 for {blocked_uri}"
        );
    }

    // 6. RBAC guards /_admin/status (403 anonymous, 200 Admin listing all 5 local routes)
    let r_admin_anon = stack
        .clone()
        .oneshot(make_req(Method::GET, "/_admin/status", None))
        .await?;
    assert_eq!(r_admin_anon.status(), StatusCode::FORBIDDEN);

    let mut admin_roles = RoleVec::<6>::new();
    admin_roles.push(UserRole("Admin".to_string()));
    let mut req_admin = make_req(Method::GET, "/_admin/status", None);
    req_admin.extensions_mut().insert(Arc::new(admin_roles));
    let r_admin_ok = stack.oneshot(req_admin).await?;
    assert_eq!(r_admin_ok.status(), StatusCode::OK);
    let status_json: serde_json::Value =
        serde_json::from_slice(&r_admin_ok.into_body().collect().await?.to_bytes())?;
    let portal_routes = status_json["servers"][0]["routes"].as_array().unwrap();
    assert_eq!(portal_routes.len(), 5);

    Ok(())
}

/// Verifies that `Query<OrdersQuery>` itself enforces the mandatory `tenant` field
/// and typed optional `min_amount` (`400 Bad Request`) even without the outer WAF layer.
#[tokio::test]
async fn test_orders_query_extractor_enforces_mandatory_and_typed_params() -> anyhow::Result<()> {
    let registry = build_registry()?;
    let svc = registry
        .get("orders_api")
        .expect("orders_api registered")
        .cloned_service();

    // Missing mandatory `tenant` -> 400 Bad Request from Query<OrdersQuery>
    let r_missing = svc
        .clone()
        .oneshot(make_req(Method::GET, "/api/orders?currency=EUR", None))
        .await?;
    assert_eq!(r_missing.status(), StatusCode::BAD_REQUEST);

    // Invalid numeric `min_amount` -> 400 Bad Request from Query<OrdersQuery>
    let r_bad_num = svc
        .clone()
        .oneshot(make_req(
            Method::GET,
            "/api/orders?tenant=acme&min_amount=not_a_number",
            None,
        ))
        .await?;
    assert_eq!(r_bad_num.status(), StatusCode::BAD_REQUEST);

    // Mandatory `tenant` alone returns all orders for that tenant
    let r_ok = svc
        .oneshot(make_req(Method::GET, "/api/orders?tenant=globex", None))
        .await?;
    assert_eq!(r_ok.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&r_ok.into_body().collect().await?.to_bytes())?;
    assert_eq!(body["tenant"], "globex");
    assert_eq!(body["orders"].as_array().unwrap().len(), 1);
    assert_eq!(body["orders"][0]["id"], 3);

    Ok(())
}
