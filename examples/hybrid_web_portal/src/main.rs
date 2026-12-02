#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! # Hybrid `Config.toml` + Embedded Rust Web Portal Example
//!
//! Demonstrates how a custom Rust application registers an in-process [`WebRouter`] handler
//! in a [`ServiceRegistry`] and delegates listener management, TLS/mTLS, `SIGHUP` hot-reloads,
//! WAF/RBAC enforcement, static SPA hosting, edge redirects, mocks, caching, and `/_admin`
//! telemetry to a declarative [`Config.toml`](../Config.toml) via [`praeco_rs::run_cli_with_registry`].
//!
//! ## Interaktives Testen
//!
//! ### 1. Server starten
//! Vom Workspace-Root aus (nutzt automatisch `examples/hybrid_web_portal/Config.toml`):
//! ```bash
//! cargo run -p hybrid_web_portal
//! ```
//! Optional mit explizitem Config-Pfad:
//! ```bash
//! cargo run -p hybrid_web_portal -- examples/hybrid_web_portal/Config.toml
//! ```
//! Der Server lauscht anschließend auf `http://127.0.0.1:8080`.
//!
//! ### 2. Im Browser testen (SPA UI)
//! Öffne `http://127.0.0.1:8080/` im Browser (oder `http://127.0.0.1:8080/orders` für
//! das SPA-Fallback-Routing). Über die Weboberfläche lassen sich Bestellungen anzeigen,
//! nach Währung filtern, neue Bestellungen anlegen und der `/stub`-Endpunkt testen.
//!
//! ### 3. Mit `curl` im zweiten Terminal testen
//! ```bash
//! # 1) Statische SPA-Startseite & SPA-Fallback (`static_files`)
//! curl -i http://127.0.0.1:8080/
//! curl -i http://127.0.0.1:8080/orders
//!
//! # 2) Edge-Redirect 301 (`redirect`)
//! curl -i http://127.0.0.1:8080/old
//!
//! # 3) Deklarativer JSON-Mock (`mock`)
//! curl -i http://127.0.0.1:8080/stub
//!
//! # 4) In-Process Rust WebRouter (`web`) + L1-Cache (1. Aufruf MISS, 2. Aufruf HIT im Header `x-praeco-cache`)
//! curl -i http://127.0.0.1:8080/api/orders
//! curl -i http://127.0.0.1:8080/api/orders
//!
//! # 5) Query-Filter (laut Config.toml erlaubt: EUR oder USD) & Einzelabruf
//! curl -i "http://127.0.0.1:8080/api/orders?currency=EUR"
//! curl -i http://127.0.0.1:8080/api/orders/1
//!
//! # 6) Neue Bestellung anlegen (POST invalidiert den Cache-Namespace `hybrid_portal`)
//! curl -i -X POST http://127.0.0.1:8080/api/orders \
//!   -H "Content-Type: application/json" \
//!   -d '{"item":"Edge Sensor","currency":"EUR","amount_cents":19900}'
//!
//! # Danach liefert GET /api/orders wieder `x-praeco-cache: MISS` inkl. der neuen Bestellung:
//! curl -i http://127.0.0.1:8080/api/orders
//!
//! # 7) Security-Checks: WAF (`Inspection`) & RBAC (ohne Admin-Rolle -> 403 Forbidden)
//! curl -i "http://127.0.0.1:8080/api/orders?currency=INVALID"
//! curl -i http://127.0.0.1:8080/_admin/status
//! ```
//!
//! ### 4. Hot-Reload (`SIGHUP`) & automatisierter Integrationstest
//! ```bash
//! # Laufenden Prozess bei geänderter Config.toml neu laden:
//! pkill -HUP -f hybrid_web_portal
//!
//! # Automatisierten Full-Stack-Test ausführen:
//! cargo test -p hybrid_web_portal
//! ```

use std::sync::Arc;

use hyper::StatusCode;
use praeco_rs::ServiceRegistry;
use praeco_rs::web::{Json, Path, Query, TraceId, UserRoles, WebRouter};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

/// Domain model representing a single order stored in the in-memory example store.
#[derive(Clone, Debug, Serialize)]
struct Order {
    /// Unique, monotonically increasing order identifier.
    id: u64,
    /// Human-readable product or service name.
    item: String,
    /// ISO-4217 currency code (e.g. `"EUR"`, `"USD"`).
    currency: String,
    /// Price in minor currency units (cents) to avoid floating-point rounding issues.
    amount_cents: u64,
}

/// Optional query parameters accepted by `GET /api/orders`.
///
/// Note that Praeco's `Inspection` WAF layer in `Config.toml` already restricts
/// `?currency=` to `EUR` or `USD` before the request reaches the Rust handler.
#[derive(Debug, Deserialize)]
struct OrdersQuery {
    /// Optional case-insensitive currency filter (e.g. `?currency=EUR`).
    currency: Option<String>,
}

/// JSON request payload expected by `POST /api/orders`.
#[derive(Debug, Deserialize)]
struct CreateOrder {
    /// Product or service name for the new order.
    item: String,
    /// Currency code for the order amount.
    currency: String,
    /// Order amount in minor units (cents).
    amount_cents: u64,
}

/// Creates the initial thread-safe, in-memory order store pre-populated with sample data.
///
/// Wrapped in `Arc<RwLock<_>>` so concurrent async handlers can read in parallel (`read()`)
/// while `POST /api/orders` acquires exclusive write access (`write()`).
fn seeded_orders() -> Arc<RwLock<Vec<Order>>> {
    Arc::new(RwLock::new(vec![
        Order {
            id: 1,
            item: "Gateway Appliance".to_string(),
            currency: "EUR".to_string(),
            amount_cents: 129_900,
        },
        Order {
            id: 2,
            item: "HSM Key Module".to_string(),
            currency: "USD".to_string(),
            amount_cents: 49_500,
        },
    ]))
}

/// Builds the [`ServiceRegistry`] containing the in-process `"orders_api"` [`WebRouter`].
///
/// The registered name `"orders_api"` must match `handler = "orders_api"` in
/// `examples/hybrid_web_portal/Config.toml` under `[Server.ReverseRoutes."/api/orders/"]`.
/// Because `strip_prefix = false` is configured there, the router receives the full
/// `/api/orders...` request paths directly without prefix rewriting.
///
/// # Endpoints registered
/// - `GET /api/orders` — lists orders (with optional `?currency=` filter) and echoes
///   Praeco's injected [`UserRoles`] and [`TraceId`] extensions.
/// - `GET /api/orders/{id}` — returns a single order by numeric `id`, or `404 Not Found`.
/// - `POST /api/orders` — appends a new [`Order`] and returns `201 Created`.
///
/// # How Automatic Cache Invalidation Works
/// Notice that the Rust handlers contain **no cache-invalidation code** at all:
/// 1. `Config.toml` enables `"Cache"` with `namespace = "hybrid_portal"`, caches
///    `GET /api/orders*`, and declares `"POST /api/orders" = ["hybrid_portal"]`
///    under `[Server.Layers.Cache.invalidations]`.
/// 2. On `POST /api/orders`, Praeco's outer `CacheLayer` matches that invalidation
///    rule before calling `orders_api` and wraps the call in `CacheFuture::Invalidate`.
/// 3. Once the handler returns HTTP `2xx` (`201 Created`) and the response body
///    finishes streaming cleanly to EOF without transport/stream errors
///    (`InvalidateOnSuccessBody`), Praeco calls
///    `SharedResponseCache::invalidate_namespace("hybrid_portal")`.
/// 4. `invalidate_namespace` atomically increments the namespace generation counter in
///    O(1) (without scanning Moka entries). Because `(global_generation,
///    namespace_generation)` is part of every `CacheKey`, all previously cached
///    `GET /api/orders*` responses immediately become cache `MISS`es (and any
///    concurrent in-flight reads from the old generation are fenced against writing
///    stale entries back). If Dragonfly L2 is enabled, this invalidation is also
///    broadcast via Pub/Sub.
fn build_registry() -> anyhow::Result<ServiceRegistry> {
    // Share the same backing store across all three route closures.
    let store_list = seeded_orders();
    let store_get = Arc::clone(&store_list);
    let store_create = Arc::clone(&store_list);

    let orders_router = WebRouter::new()
        .get(
            "/api/orders",
            move |Query(q): Query<OrdersQuery>, roles: UserRoles, TraceId(trace_id): TraceId| {
                let store = Arc::clone(&store_list);
                async move {
                    let orders = store.read().await;
                    let filtered: Vec<Order> = orders
                        .iter()
                        .filter(|o| {
                            q.currency
                                .as_deref()
                                .is_none_or(|c| o.currency.eq_ignore_ascii_case(c))
                        })
                        .cloned()
                        .collect();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "source": "in_process_rust",
                            "orders": filtered,
                            // Demonstrate zero-hop access to Praeco's upstream RBAC & TraceId extensions.
                            "roles": roles.as_slice().iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
                            "trace_id": trace_id,
                        })),
                    )
                }
            },
        )?
        .get(
            "/api/orders/{id}",
            move |Path(id): Path<u64>, TraceId(trace_id): TraceId| {
                let store = Arc::clone(&store_get);
                async move {
                    let orders = store.read().await;
                    match orders.iter().find(|o| o.id == id).cloned() {
                        Some(order) => (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "source": "in_process_rust",
                                "order": order,
                                "trace_id": trace_id,
                            })),
                        ),
                        None => (
                            StatusCode::NOT_FOUND,
                            Json(serde_json::json!({
                                "error": "Order not found",
                                "id": id,
                            })),
                        ),
                    }
                }
            },
        )?
        .post(
            "/api/orders",
            move |TraceId(trace_id): TraceId, Json(payload): Json<CreateOrder>| {
                let store = Arc::clone(&store_create);
                async move {
                    let mut orders = store.write().await;
                    let next_id = orders.iter().map(|o| o.id).max().unwrap_or(0) + 1;
                    let created = Order {
                        id: next_id,
                        item: payload.item,
                        currency: payload.currency,
                        amount_cents: payload.amount_cents,
                    };
                    orders.push(created.clone());
                    // No manual cache purge here: returning 201 Created causes Praeco's outer
                    // `CacheLayer` (`InvalidateOnSuccessBody`) to bump `"hybrid_portal"` once this
                    // JSON body finishes streaming cleanly to EOF.
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "created": created,
                            "trace_id": trace_id,
                        })),
                    )
                }
            },
        )?;

    // Register the WebRouter once at startup; Praeco validates the name during config load
    // and on every subsequent SIGHUP hot-reload.
    let mut registry = ServiceRegistry::new();
    registry.register_web("orders_api", orders_router)?;
    Ok(registry)
}

/// Binary entry point: registers in-process web handlers and hands lifecycle control to Praeco.
///
/// When invoked without an explicit config argument (`cargo run -p hybrid_web_portal`),
/// always switches the working directory to this example crate's manifest directory so it
/// loads `examples/hybrid_web_portal/Config.toml` (and resolves `root_dir = "public"`) instead
/// of accidentally picking up a `Config.toml` in the workspace root.
fn main() -> anyhow::Result<()> {
    if std::env::args_os().nth(1).is_none() {
        std::env::set_current_dir(env!("CARGO_MANIFEST_DIR"))?;
    }
    let registry = build_registry()?;
    praeco_rs::run_cli_with_registry(registry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty, Full};
    use hyper::{Method, Request, StatusCode, header};
    use praeco_rs::{
        SrvBody, SrvError, build_service_stack_with_registry,
        configuration::{Config, RoleVec, UserRole},
        configure_global_response_cache,
    };
    use tower::ServiceExt;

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
    /// covers `static_files` + SPA fallback, `redirect`, `mock`, `web` (`WebRouter`) with
    /// L1 cache `MISS` -> `HIT` -> `POST` invalidation, WAF `Inspection`, and RBAC `/_admin/status`.
    #[tokio::test]
    async fn test_hybrid_web_portal_config_and_all_routes() -> anyhow::Result<()> {
        praeco_rs::middleware::admin::init_process_start_time();
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        std::env::set_current_dir(manifest_dir)?;

        let registry = build_registry()?;
        let config = Config::load_with_registry("Config.toml", Some(&registry))?;
        configure_global_response_cache(config.cache.as_ref());

        let srv_cfg = Arc::new(
            config
                .servers
                .first()
                .expect("hybrid_web_portal server configured")
                .clone(),
        );
        let stack = build_service_stack_with_registry(&srv_cfg, &registry)?;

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

        // 4. WebRouter API + Cache (MISS -> HIT -> POST invalidation -> MISS)
        let r_orders_1 = stack
            .clone()
            .oneshot(make_req(Method::GET, "/api/orders?currency=EUR", None))
            .await?;
        assert_eq!(r_orders_1.status(), StatusCode::OK);
        assert_eq!(r_orders_1.headers().get("x-praeco-cache").unwrap(), "MISS");
        let orders_1: serde_json::Value =
            serde_json::from_slice(&r_orders_1.into_body().collect().await?.to_bytes())?;
        assert_eq!(orders_1["source"], "in_process_rust");
        assert_eq!(orders_1["orders"].as_array().unwrap().len(), 1);

        let r_orders_hit = stack
            .clone()
            .oneshot(make_req(Method::GET, "/api/orders?currency=EUR", None))
            .await?;
        assert_eq!(r_orders_hit.status(), StatusCode::OK);
        assert_eq!(r_orders_hit.headers().get("x-praeco-cache").unwrap(), "HIT");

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
            .oneshot(make_req(Method::GET, "/api/orders?currency=EUR", None))
            .await?;
        assert_eq!(r_orders_after.status(), StatusCode::OK);
        assert_eq!(r_orders_after.headers().get("x-praeco-cache").unwrap(), "MISS");
        let orders_after: serde_json::Value =
            serde_json::from_slice(&r_orders_after.into_body().collect().await?.to_bytes())?;
        assert_eq!(orders_after["orders"].as_array().unwrap().len(), 2);

        // 5. Inspection WAF rejects unlisted path (403 Forbidden)
        let r_waf = stack
            .clone()
            .oneshot(make_req(Method::GET, "/unlisted", None))
            .await?;
        assert_eq!(r_waf.status(), StatusCode::FORBIDDEN);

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
}
